// Copyright (C) 2026 The Falco Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/selection"
	"k8s.io/apimachinery/pkg/types"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/apimachinery/pkg/util/validation"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	_ "k8s.io/client-go/plugin/pkg/client/auth"
	"k8s.io/client-go/util/flowcontrol"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/certwatcher"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/metrics/filters"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/webhook"

	artifactv1alpha1 "github.com/falcosecurity/falco-operator/api/artifact/v1alpha1"
	instancev1alpha1 "github.com/falcosecurity/falco-operator/api/instance/v1alpha1"
	artifactnodectr "github.com/falcosecurity/falco-operator/controllers/instance/artifact/artifactnode"
	artifactconfigctr "github.com/falcosecurity/falco-operator/controllers/instance/artifact/config"
	artifactpluginctr "github.com/falcosecurity/falco-operator/controllers/instance/artifact/plugin"
	artifactrulesfilectr "github.com/falcosecurity/falco-operator/controllers/instance/artifact/rulesfile"
	"github.com/falcosecurity/falco-operator/controllers/instance/component"
	"github.com/falcosecurity/falco-operator/controllers/instance/falco"
	configmapctr "github.com/falcosecurity/falco-operator/controllers/instance/reference/configmap"
	secretctr "github.com/falcosecurity/falco-operator/controllers/instance/reference/secret"
	"github.com/falcosecurity/falco-operator/internal/pkg/artifact"
	"github.com/falcosecurity/falco-operator/internal/pkg/artifactcache"
	"github.com/falcosecurity/falco-operator/internal/pkg/artifactserver"
	"github.com/falcosecurity/falco-operator/internal/pkg/controllerhelper"
	"github.com/falcosecurity/falco-operator/internal/pkg/envutil"
	"github.com/falcosecurity/falco-operator/internal/pkg/image"
	"github.com/falcosecurity/falco-operator/internal/pkg/index"
	"github.com/falcosecurity/falco-operator/internal/pkg/instance"
	"github.com/falcosecurity/falco-operator/internal/pkg/logging"
	"github.com/falcosecurity/falco-operator/internal/pkg/resources"
	"github.com/falcosecurity/falco-operator/internal/pkg/tlsutil"
	"github.com/falcosecurity/falco-operator/internal/pkg/version"
)

var (
	scheme   = runtime.NewScheme()
	setupLog = ctrl.Log.WithName("setup")
)

// stringSliceFlag accumulates repeated string flag values into a slice.
type stringSliceFlag []string

func (s *stringSliceFlag) String() string {
	return strings.Join(*s, ",")
}

func (s *stringSliceFlag) Set(value string) error {
	*s = append(*s, value)
	return nil
}

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))

	utilruntime.Must(instancev1alpha1.AddToScheme(scheme))
	utilruntime.Must(artifactv1alpha1.AddToScheme(scheme))
	// +kubebuilder:scaffold:scheme
}

func main() {
	var metricsAddr string
	var metricsCertPath, metricsCertName, metricsCertKey string
	var webhookCertPath, webhookCertName, webhookCertKey string
	var enableLeaderElection bool
	var probeAddr string
	var kubeAPIQPS float64
	var kubeAPIBurst int
	var secureMetrics bool
	var enableHTTP2 bool
	var excludedLabels stringSliceFlag
	var tlsOpts []func(*tls.Config)
	var opts zap.Options

	flag.StringVar(&metricsAddr, "metrics-bind-address", "0", "The address the metrics endpoint binds to. "+
		"Use :8443 for HTTPS or :8080 for HTTP, or leave as 0 to disable the metrics service.")
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "The address the probe endpoint binds to.")
	flag.Float64Var(&kubeAPIQPS, "kube-api-qps", 50,
		"Sustained rate of requests this operator may send to the Kubernetes API server, shared by all of its clients. "+
			"One change of an artifact can mean a write to the ArtifactNode of every node, so this spreads such a burst "+
			"out instead of sending it at once. Zero or less disables client-side limiting.")
	flag.IntVar(&kubeAPIBurst, "kube-api-burst", 100,
		"Burst of requests this operator may send to the Kubernetes API server above --kube-api-qps.")
	flag.BoolVar(&enableLeaderElection, "leader-elect", false,
		"Enable leader election for controller manager. "+
			"Enabling this will ensure there is only one active controller manager.")
	flag.BoolVar(&secureMetrics, "metrics-secure", true,
		"If set, the metrics endpoint is served securely via HTTPS. Use --metrics-secure=false to use HTTP instead.")
	flag.StringVar(&webhookCertPath, "webhook-cert-path", "", "The directory that contains the webhook certificate.")
	flag.StringVar(&webhookCertName, "webhook-cert-name", "tls.crt", "The name of the webhook certificate file.")
	flag.StringVar(&webhookCertKey, "webhook-cert-key", "tls.key", "The name of the webhook key file.")
	flag.StringVar(&metricsCertPath, "metrics-cert-path", "",
		"The directory that contains the metrics server certificate.")
	flag.StringVar(&metricsCertName, "metrics-cert-name", "tls.crt", "The name of the metrics server certificate file.")
	flag.StringVar(&metricsCertKey, "metrics-cert-key", "tls.key", "The name of the metrics server key file.")
	flag.BoolVar(&enableHTTP2, "enable-http2", false,
		"If set, HTTP/2 will be enabled for the metrics and webhook servers")
	flag.Var(&excludedLabels, "excluded-labels",
		"A label key to exclude from propagation onto operator-generated resources. "+
			"The '*' wildcard is supported (e.g. kustomize.toolkit.fluxcd.io/*). May be repeated.")

	var artifactServeAddr string
	var artifactCacheDir string
	var artifactCacheEvictionGracePeriod time.Duration
	var artifactServerURL string
	var clusterDomain string
	var artifactDownloadTimeout time.Duration
	var artifactOperatorKubeAPIQPS float64
	var artifactOperatorKubeAPIBurst int
	var artifactServerCertPath, artifactServerCertName, artifactServerCertKey string
	var artifactServerClientCAFile string
	var artifactClientCertIssuerName string
	var artifactCABundleConfigMapName string
	var artifactClientCertDuration, artifactClientCertRenewBefore time.Duration
	var imageRegistry string
	var artifactOperatorEnforceRequirements bool
	var artifactOperatorAppArmorUnconfined bool
	var artifactServerMaxConcurrentRequests int
	flag.StringVar(&artifactServeAddr, "artifact-serve-addr", ":8082",
		"Address the artifact HTTP server binds to. Per-node artifact-operators download OCI artifacts from this server.")
	flag.StringVar(&artifactCacheDir, "artifact-cache-dir", "/var/cache/falco-operator/artifacts",
		"Directory used to cache OCI artifact tarballs served by the artifact HTTP server.")
	flag.DurationVar(&artifactCacheEvictionGracePeriod, "artifact-cache-eviction-grace-period",
		artifactcache.DefaultEvictionGracePeriod,
		"How long a dereferenced OCI artifact blob lingers on disk (still servable) before being "+
			"deleted, absorbing a delete-then-recreate of the same artifact without a registry "+
			"re-pull. Set to 0 to delete immediately instead (today's original behavior).")
	flag.StringVar(&artifactServerURL, "artifact-server-url", "",
		"URL of the artifact HTTP server to advertise to artifact-operator sidecars. "+
			"Overrides the default in-cluster URL derived from OPERATOR_NAMESPACE. "+
			"Useful when running the operator outside the cluster (e.g. during local development).")
	flag.StringVar(&clusterDomain, "cluster-domain", "cluster.local", "Cluster DNS domain used for the default artifact server URL.")
	flag.DurationVar(&artifactDownloadTimeout, "artifact-download-timeout", artifact.DefaultDownloadTimeout,
		"Maximum duration of one complete download from the artifact server, injected into artifact-operator sidecars. Must be positive.")
	flag.Float64Var(&artifactOperatorKubeAPIQPS, "artifact-operator-kube-api-qps", 5,
		"Sustained rate of requests each artifact-operator sidecar may send to the Kubernetes API server, injected into "+
			"the sidecars. There is one per node, so the cluster-wide ceiling is the number of nodes times this value. "+
			"Zero or less disables their client-side limiting.")
	flag.IntVar(&artifactOperatorKubeAPIBurst, "artifact-operator-kube-api-burst", 10,
		"Burst of requests each artifact-operator sidecar may send above --artifact-operator-kube-api-qps.")
	flag.StringVar(&artifactServerCertPath, "artifact-server-cert-path", "",
		"The directory that contains the artifact server's TLS certificate. When set, the artifact "+
			"HTTP server serves over HTTPS instead of plain HTTP.")
	flag.StringVar(&artifactServerCertName, "artifact-server-cert-name", "tls.crt", "The name of the artifact server certificate file.")
	flag.StringVar(&artifactServerCertKey, "artifact-server-cert-key", "tls.key", "The name of the artifact server key file.")
	flag.StringVar(&artifactServerClientCAFile, "artifact-server-client-ca-file", "",
		"Path to a PEM file containing the CA bundle used to verify client certificates presented by "+
			"artifact-operator sidecars. Requires --artifact-server-cert-path to also be set. When set, "+
			"the artifact server requires mTLS client certificates from all callers.")
	flag.StringVar(&artifactClientCertIssuerName, "artifact-client-cert-issuer-name", "",
		"Name of the cert-manager ClusterIssuer used to sign a unique, per-Falco-instance artifact "+
			"client mTLS certificate (with a SPIFFE URI SAN identifying the instance) in each instance's "+
			"own namespace. Empty disables per-instance mTLS certificate provisioning.")
	flag.StringVar(&artifactCABundleConfigMapName, "artifact-ca-bundle-configmap-name", "",
		"Name of the trust-manager Bundle-synced ConfigMap every artifact-operator sidecar reads to "+
			"verify the artifact server's certificate. Sourcing from this (rather than each sidecar's own "+
			"per-instance Secret) lets the Bundle hold two CA sources at once during a CA rotation, so a "+
			"sidecar keeps trusting the server (and vice versa) regardless of which side has rotated "+
			"first. Requires that Falco instance's own namespace be labeled for trust-manager sync; see "+
			"the chart's mtls.trustLabel value.")
	flag.DurationVar(&artifactClientCertDuration, "artifact-client-cert-duration", falco.DefaultArtifactClientCertDuration,
		"Validity period for a per-instance artifact client mTLS certificate.")
	flag.DurationVar(&artifactClientCertRenewBefore, "artifact-client-cert-renew-before", falco.DefaultArtifactClientCertRenewBefore,
		"How long before expiry cert-manager renews a per-instance artifact client mTLS certificate.")
	flag.StringVar(&imageRegistry, "image-registry", "",
		"Registry used instead of Docker Hub for the default images of Falco, artifact-operator, components "+
			"and auxiliary containers. Format: host[:port][/prefix]. Image tags are preserved and explicit "+
			"image overrides take precedence. Empty uses the default registry.")
	flag.BoolVar(&artifactOperatorEnforceRequirements, "enforce-requirements", true,
		"Whether the artifact-operator sidecar enforces artifact compatibility requirements. "+
			"Set to false to install artifacts regardless of Falco version or plugin dependency constraints.")
	flag.BoolVar(&artifactOperatorAppArmorUnconfined, "artifact-operator-apparmor-unconfined", false,
		"Run the artifact-operator sidecar with the Unconfined AppArmor profile. Enable on nodes where the "+
			"container runtime's default AppArmor profile blocks SIGHUP to Falco with permission denied. "+
			"Only a Falco earlier than 0.45.0 is reloaded with SIGHUP; later versions need no exception. "+
			"Requires Kubernetes 1.30 or later.")
	flag.IntVar(&artifactServerMaxConcurrentRequests, "artifact-server-max-concurrent-requests", 0,
		"Maximum number of concurrent artifact blob transfers the server handles simultaneously. "+
			"Excess requests receive 503 with a jittered Retry-After so retries spread out. "+
			"0 disables the limit (unlimited concurrency).")

	opts.BindFlags(flag.CommandLine)
	flag.Parse()

	if err := envutil.BindFlagEnv(flag.CommandLine); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	if err := image.SetRegistry(imageRegistry); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if artifactDownloadTimeout <= 0 {
		_, _ = fmt.Fprintln(os.Stderr, "artifact download timeout must be positive; configure --artifact-download-timeout or ARTIFACT_DOWNLOAD_TIMEOUT")
		os.Exit(1)
	}
	resources.SetArtifactOperatorEnforceRequirements(artifactOperatorEnforceRequirements)
	resources.SetArtifactOperatorAppArmorUnconfined(artifactOperatorAppArmorUnconfined)
	resources.SetArtifactDownloadTimeout(artifactDownloadTimeout)
	resources.SetArtifactOperatorKubeAPILimits(artifactOperatorKubeAPIQPS, artifactOperatorKubeAPIBurst)

	ctrl.SetLogger(logging.FilterEventRejectionOnTerminatingNamespace(zap.New(zap.UseFlagOptions(&opts))))

	// Resolve the required URL before starting clients or reconcilers. An explicit
	// flag or environment variable takes precedence over the in-cluster Service.
	operatorNamespace := os.Getenv("OPERATOR_NAMESPACE")
	if artifactServerURL == "" && operatorNamespace != "" {
		serviceName := os.Getenv("OPERATOR_SERVICE_NAME")
		if serviceName == "" {
			serviceName = "falco-operator"
		}
		var err error
		artifactServerURL, err = artifactServiceURL(operatorNamespace, serviceName, clusterDomain, artifactServeAddr, artifactServerCertPath != "")
		if err != nil {
			setupLog.Error(err, "unable to derive artifact server URL")
			os.Exit(1)
		}
	}
	if strings.TrimSpace(artifactServerURL) == "" {
		setupLog.Error(nil, "artifact server URL is required; configure --artifact-server-url or ARTIFACT_SERVER_URL")
		os.Exit(1)
	}
	setupLog.Info("Artifact server URL configured for sidecar injection", "url", artifactServerURL)
	resources.SetArtifactServerURL(artifactServerURL)

	setupLog.Info("Starting instance operator", "version", version.SemVersion, "commit", version.GitCommit,
		"buildDate", version.BuildDate, "compiler", version.Compiler, "platform", version.Platform,
		"imageRegistry", image.Registry, "artifactOperatorTag", version.ArtifactOperatorTag)
	// if the enable-http2 flag is false (the default), http/2 should be disabled
	// due to its vulnerabilities. More specifically, disabling http/2 will
	// prevent from being vulnerable to the HTTP/2 Stream Cancellation and
	// Rapid Reset CVEs. For more information see:
	// - https://github.com/advisories/GHSA-qppj-fm5r-hxr3
	// - https://github.com/advisories/GHSA-4374-p667-p6c8
	disableHTTP2 := func(c *tls.Config) {
		setupLog.Info("disabling http/2")
		c.NextProtos = []string{"http/1.1"}
	}

	if !enableHTTP2 {
		tlsOpts = append(tlsOpts, disableHTTP2)
	}

	// Create watchers for metrics and webhooks certificates
	var metricsCertWatcher, webhookCertWatcher *certwatcher.CertWatcher

	// Initial webhook TLS options
	webhookTLSOpts := tlsOpts

	if webhookCertPath != "" {
		setupLog.Info("Initializing webhook certificate watcher using provided certificates",
			"webhook-cert-path", webhookCertPath, "webhook-cert-name", webhookCertName, "webhook-cert-key", webhookCertKey)

		var err error
		webhookCertWatcher, err = certwatcher.New(
			filepath.Join(webhookCertPath, webhookCertName),
			filepath.Join(webhookCertPath, webhookCertKey),
		)
		if err != nil {
			setupLog.Error(err, "Failed to initialize webhook certificate watcher")
			os.Exit(1)
		}

		webhookTLSOpts = append(webhookTLSOpts, func(config *tls.Config) {
			config.GetCertificate = webhookCertWatcher.GetCertificate
		})
	}

	webhookServer := webhook.NewServer(webhook.Options{
		TLSOpts: webhookTLSOpts,
	})

	// Metrics server options. The --metrics-bind-address and --metrics-secure flags
	// can be set via the Helm chart's `extraArgs` value. See:
	// https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/metrics/server
	metricsServerOptions := metricsserver.Options{
		BindAddress:   metricsAddr,
		SecureServing: secureMetrics,
		TLSOpts:       tlsOpts,
	}

	if secureMetrics {
		// Protect the metrics endpoint with authn/authz. See:
		// https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/metrics/filters#WithAuthenticationAndAuthorization
		metricsServerOptions.FilterProvider = filters.WithAuthenticationAndAuthorization
	}

	// Without explicit certs, controller-runtime generates self-signed certs for the metrics
	// server. Not recommended for production; pass --metrics-cert-path via the Helm chart's
	// `extraArgs` together with a Secret mounted via `volumes`/`volumeMounts`.
	if metricsCertPath != "" {
		setupLog.Info("Initializing metrics certificate watcher using provided certificates",
			"metrics-cert-path", metricsCertPath, "metrics-cert-name", metricsCertName, "metrics-cert-key", metricsCertKey)

		var err error
		metricsCertWatcher, err = certwatcher.New(
			filepath.Join(metricsCertPath, metricsCertName),
			filepath.Join(metricsCertPath, metricsCertKey),
		)
		if err != nil {
			setupLog.Error(err, "to initialize metrics certificate watcher", "error", err)
			os.Exit(1)
		}

		metricsServerOptions.TLSOpts = append(metricsServerOptions.TLSOpts, func(config *tls.Config) {
			config.GetCertificate = metricsCertWatcher.GetCertificate
		})
	}

	// Artifact server TLS/mTLS: opt-in, plain HTTP by default (unchanged from today). Setting
	// --artifact-server-cert-path switches it to HTTPS; additionally setting
	// --artifact-server-client-ca-file requires and verifies client certificates (mTLS).
	var artifactServerCertWatcher *certwatcher.CertWatcher
	var artifactServerClientCA *tlsutil.CAWatcher
	var artifactOpts []artifactserver.Option

	if artifactServerCertPath != "" {
		setupLog.Info("Initializing artifact server certificate watcher using provided certificates",
			"artifact-server-cert-path", artifactServerCertPath,
			"artifact-server-cert-name", artifactServerCertName, "artifact-server-cert-key", artifactServerCertKey)

		var err error
		artifactServerCertWatcher, err = certwatcher.New(
			filepath.Join(artifactServerCertPath, artifactServerCertName),
			filepath.Join(artifactServerCertPath, artifactServerCertKey),
		)
		if err != nil {
			setupLog.Error(err, "Failed to initialize artifact server certificate watcher")
			os.Exit(1)
		}
		artifactOpts = append(artifactOpts, artifactserver.WithTLS(artifactServerCertWatcher))
	}

	if artifactServerClientCAFile != "" {
		setupLog.Info("Initializing artifact server client CA watcher (mTLS enabled)",
			"artifact-server-client-ca-file", artifactServerClientCAFile)

		var err error
		artifactServerClientCA, err = tlsutil.NewCAWatcher(artifactServerClientCAFile)
		if err != nil {
			setupLog.Error(err, "Failed to initialize artifact server client CA watcher")
			os.Exit(1)
		}
		artifactOpts = append(artifactOpts, artifactserver.WithClientCAs(artifactServerClientCA))
	}

	// Build the label filter applied to generated resources.
	labelFilter := instance.NewLabelFilter(excludedLabels)
	setupLog.V(4).Info("Label propagation filter", "excludedLabels", []string(excludedLabels))

	restConfig := ctrl.GetConfigOrDie()
	if kubeAPIQPS > 0 {
		restConfig.RateLimiter = flowcontrol.NewTokenBucketRateLimiter(float32(kubeAPIQPS), kubeAPIBurst)
	}

	mgr, err := ctrl.NewManager(restConfig, ctrl.Options{
		Scheme: scheme,
		Cache: cache.Options{
			ByObject: map[client.Object]cache.ByObject{
				// Only Falco pods concern the operator, recognized by their instance label. The API server filters the
				// watch, so the operator is not sent the updates of pods that do not carry it.
				// The label is a common one, so many other pods carry it too: only what the operator reads of a pod
				// is kept.
				&corev1.Pod{}: {Label: falcoPodSelector(), Transform: stripPod},
				// Every Node is needed, for the artifacts' selectors, but only its name and labels are read. The rest
				// (the image list in particular) is dropped before it is cached.
				&corev1.Node{}: {Transform: stripNode},
			},
		},
		Metrics:                metricsServerOptions,
		WebhookServer:          webhookServer,
		HealthProbeBindAddress: probeAddr,
		LeaderElection:         enableLeaderElection,
		LeaderElectionID:       "1d54f32f.falcosecurity.dev",
		// LeaderElectionReleaseOnCancel defines if the leader should step down voluntarily
		// when the Manager ends. This requires the binary to immediately end when the
		// Manager is stopped, otherwise, this setting is unsafe. Setting this significantly
		// speeds up voluntary leader transitions as the new leader don't have to wait
		// LeaseDuration time first.
		//
		// In the default scaffold provided, the program ends immediately after
		// the manager stops, so would be fine to enable this option. However,
		// if you are doing or is intended to do any operation such as perform cleanups
		// after the manager stops then its usage might be unsafe.
		// LeaderElectionReleaseOnCancel: true,
	})
	if err != nil {
		setupLog.Error(err, "unable to start manager")
		os.Exit(1)
	}

	ctx := ctrl.SetupSignalHandler()

	for _, idx := range index.InstanceOperator {
		if err := mgr.GetFieldIndexer().IndexField(ctx, idx.Object, idx.Field, idx.ExtractValueFn); err != nil {
			setupLog.Error(err, "unable to register field index", "field", idx.Field)
			os.Exit(1)
		}
	}

	if err = falco.NewReconciler(
		mgr.GetClient(), mgr.GetScheme(), mgr.GetEventRecorder("falco-controller"),
		falco.WithLabelFilter(labelFilter),
		falco.WithArtifactMTLS(artifactClientCertIssuerName, artifactCABundleConfigMapName, artifactClientCertDuration, artifactClientCertRenewBefore),
	).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "Falco")
		os.Exit(1)
	}

	// SPIFFE-based authorization: a client cert signed by our own CA is necessary but not
	// sufficient (every per-instance cert shares that CA); this additionally checks the SPIFFE
	// identity against the Falco instances the manager's own cache already knows about. Only
	// meaningful together with the client-CA verification configured above.
	if artifactServerClientCA != nil {
		artifactOpts = append(artifactOpts, artifactserver.WithAuthorizer(
			artifactserver.NewAuthorizer(mgr.GetClient(), mgr.GetLogger())))
	}

	if err = component.NewReconciler(
		mgr.GetClient(), mgr.GetScheme(), mgr.GetEventRecorder("component-controller"),
		component.WithLabelFilter(labelFilter),
	).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "Component")
		os.Exit(1)
	}

	if err := configmapctr.NewConfigMapReconciler(
		mgr.GetClient(), mgr.GetScheme(),
	).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", configmapctr.ControllerName)
		os.Exit(1)
	}

	if err := secretctr.NewSecretReconciler(
		mgr.GetClient(), mgr.GetScheme(),
	).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", secretctr.ControllerName)
		os.Exit(1)
	}

	artifactCache := artifactcache.NewCache(artifactCacheDir,
		artifactcache.WithEvictionGracePeriod(artifactCacheEvictionGracePeriod))
	if err := artifactCache.Load(); err != nil {
		setupLog.Error(err, "unable to load artifact cache snapshot")
		os.Exit(1)
	}

	if err := artifactrulesfilectr.NewRulesfileAggregatorReconciler(
		mgr.GetClient(), mgr.GetScheme(), mgr.GetEventRecorder("instance-artifact-rulesfile"), artifactCache,
	).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", artifactrulesfilectr.ControllerName)
		os.Exit(1)
	}

	if err := artifactpluginctr.NewPluginAggregatorReconciler(
		mgr.GetClient(), mgr.GetScheme(), mgr.GetEventRecorder("instance-artifact-plugin"), artifactCache,
	).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", artifactpluginctr.ControllerName)
		os.Exit(1)
	}

	if err := artifactconfigctr.NewConfigAggregatorReconciler(
		mgr.GetClient(), mgr.GetScheme(),
	).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", artifactconfigctr.ControllerName)
		os.Exit(1)
	}

	if err := artifactnodectr.NewArtifactNodeReconciler(
		mgr.GetClient(), mgr.GetEventRecorder(artifactnodectr.ControllerName),
	).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", artifactnodectr.ControllerName)
		os.Exit(1)
	}

	// +kubebuilder:scaffold:builder

	if metricsCertWatcher != nil {
		setupLog.Info("Adding metrics certificate watcher to manager")
		if err := mgr.Add(metricsCertWatcher); err != nil {
			setupLog.Error(err, "unable to add metrics certificate watcher to manager")
			os.Exit(1)
		}
	}

	if webhookCertWatcher != nil {
		setupLog.Info("Adding webhook certificate watcher to manager")
		if err := mgr.Add(webhookCertWatcher); err != nil {
			setupLog.Error(err, "unable to add webhook certificate watcher to manager")
			os.Exit(1)
		}
	}

	if artifactServerCertWatcher != nil {
		setupLog.Info("Adding artifact server certificate watcher to manager")
		if err := mgr.Add(artifactServerCertWatcher); err != nil {
			setupLog.Error(err, "unable to add artifact server certificate watcher to manager")
			os.Exit(1)
		}
	}

	if artifactServerClientCA != nil {
		setupLog.Info("Adding artifact server client CA watcher to manager")
		if err := mgr.Add(artifactServerClientCA); err != nil {
			setupLog.Error(err, "unable to add artifact server client CA watcher to manager")
			os.Exit(1)
		}
	}

	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		setupLog.Error(err, "unable to set up health check")
		os.Exit(1)
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		setupLog.Error(err, "unable to set up ready check")
		os.Exit(1)
	}

	// Starts the centralized OCI artifact HTTP server that per-node artifact-operators download
	// artifacts from. With leader election enabled, the manager starts it only on the leader.
	if artifactServerMaxConcurrentRequests > 0 {
		artifactOpts = append(artifactOpts, artifactserver.WithMaxConcurrentRequests(artifactServerMaxConcurrentRequests))
	}
	if podName := os.Getenv("OPERATOR_POD_NAME"); podName != "" {
		routingClient, err := client.New(mgr.GetConfig(), client.Options{Scheme: mgr.GetScheme(), HTTPClient: mgr.GetHTTPClient()})
		if err != nil {
			setupLog.Error(err, "unable to create artifact server routing client")
			os.Exit(1)
		}
		artifactOpts = append(artifactOpts, artifactserver.WithPodRouting(routingClient, &corev1.ObjectReference{
			Namespace: operatorNamespace, Name: podName, UID: types.UID(os.Getenv("OPERATOR_POD_UID")),
		}, os.Getenv("OPERATOR_SERVICE_NAME"), enableLeaderElection))
	}
	artifactSrv := artifactserver.New(artifactCache, artifactOpts...)
	if err := artifactSrv.ResetRouting(ctx); err != nil {
		setupLog.Error(err, "unable to reset artifact server routing before manager startup")
		os.Exit(1)
	}
	if err := mgr.Add(manager.RunnableFunc(func(ctx context.Context) error {
		return artifactSrv.Start(ctx, artifactServeAddr)
	})); err != nil {
		setupLog.Error(err, "unable to add artifact server to manager")
		os.Exit(1)
	}

	if err := mgr.Add(artifactcache.NewSweeper(artifactCache, artifactcache.DefaultSweepInterval)); err != nil {
		setupLog.Error(err, "unable to add artifact cache sweep to manager")
		os.Exit(1)
	}

	if artifactClientCertIssuerName != "" {
		setupLog.Info("Per-instance artifact client mTLS certificate provisioning enabled",
			"issuerName", artifactClientCertIssuerName, "caBundleConfigMapName", artifactCABundleConfigMapName,
			"duration", artifactClientCertDuration, "renewBefore", artifactClientCertRenewBefore)
	}

	setupLog.Info("starting manager")
	if err := mgr.Start(ctx); err != nil {
		setupLog.Error(err, "problem running manager")
		os.Exit(1)
	}
}

func artifactServiceURL(namespace, serviceName, clusterDomain, bindAddress string, secure bool) (string, error) {
	if problems := validation.IsDNS1123Subdomain(clusterDomain); len(problems) != 0 {
		return "", fmt.Errorf("invalid cluster DNS domain %q: %s", clusterDomain, strings.Join(problems, "; "))
	}
	_, port, err := net.SplitHostPort(bindAddress)
	if err != nil {
		return "", fmt.Errorf("invalid artifact server bind address: %w", err)
	}
	scheme := "http"
	if secure {
		scheme = "https"
	}
	host := net.JoinHostPort(serviceName+"."+namespace+".svc."+clusterDomain, port)
	return scheme + "://" + host, nil
}

// stripNode keeps of a Node what the operator reads, its metadata without managed fields, and drops the rest before
// it is cached. With thousands of nodes, their status (image lists, conditions, addresses) is most of the cache.
func stripNode(obj any) (any, error) {
	node, ok := obj.(*corev1.Node)
	if !ok {
		return obj, nil
	}
	node.ManagedFields = nil
	node.Status = corev1.NodeStatus{}
	return node, nil
}

// stripPod keeps of a Pod what the operator reads: its metadata without managed fields, the node it runs on and
// its phase. The instance label that selects the cached pods is a common one, so the cache holds far more pods
// than the Falco ones, and their specs and statuses would be most of it.
func stripPod(obj any) (any, error) {
	pod, ok := obj.(*corev1.Pod)
	if !ok {
		return obj, nil
	}
	pod.ManagedFields = nil
	pod.Spec = corev1.PodSpec{NodeName: pod.Spec.NodeName}
	pod.Status = corev1.PodStatus{Phase: pod.Status.Phase}
	return pod, nil
}

// falcoPodSelector selects the pods that carry the Falco instance label, whatever its value: the label Falco pods
// are recognized by (see controllerhelper.FalcoInstanceLabel).
func falcoPodSelector() labels.Selector {
	requirement, err := labels.NewRequirement(controllerhelper.FalcoInstanceLabel, selection.Exists, nil)
	if err != nil {
		panic(err) // a constant key with no values cannot be invalid
	}
	return labels.NewSelector().Add(*requirement)
}
