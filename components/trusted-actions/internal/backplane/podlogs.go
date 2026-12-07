package backplane

import (
	"context"
	"fmt"
	"io"

	"github.com/sirupsen/logrus"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
)

var (
	_ PodLogProvider = (*BackplaneProvider)(nil)
	_ PodLogProvider = (*KubeconfigProvider)(nil)
)

// clientsetPodLogReader reads pod logs with a typed clientset. The dynamic
// client used by every other Kube action decodes responses into
// unstructured objects, which cannot carry a text/plain log stream or the
// log query parameters, hence the separate client.
type clientsetPodLogReader struct {
	clientset kubernetes.Interface
}

func newPodLogReader(clientset kubernetes.Interface) PodLogReader {
	return &clientsetPodLogReader{clientset: clientset}
}

func (r *clientsetPodLogReader) StreamLogs(ctx context.Context, namespace, pod string, opts PodLogOptions) (io.ReadCloser, error) {
	stream, err := r.clientset.CoreV1().Pods(namespace).GetLogs(pod, &corev1.PodLogOptions{
		Container:    opts.Container,
		TailLines:    opts.TailLines,
		SinceSeconds: opts.SinceSeconds,
		Previous:     opts.Previous,
		LimitBytes:   opts.LimitBytes,
	}).Stream(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to stream logs for pod %s/%s: %w", namespace, pod, err)
	}
	return stream, nil
}

// GetPodLogReader opens a backplane session scoped to rbacRules and returns a
// reader that fetches logs through it.
func (b *BackplaneProvider) GetPodLogReader(ctx context.Context, clusterID, actionName string, rbacRules []RBACRule) (PodLogReader, error) {
	config, err := b.requestAccessAndConfig(ctx, clusterID, actionName, rbacRules)
	if err != nil {
		return nil, err
	}

	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		return nil, fmt.Errorf("failed to create kubernetes clientset for proxy: %w", err)
	}

	return newPodLogReader(clientset), nil
}

// GetPodLogReader builds a log reader from the local kubeconfig. As with the
// other KubeconfigProvider methods, the RBAC rules are not enforced: this
// provider is for local development only.
func (k *KubeconfigProvider) GetPodLogReader(_ context.Context, clusterID, _ string, rbacRules []RBACRule) (PodLogReader, error) {
	k.logger.WithFields(logrus.Fields{
		"cluster_id": clusterID,
		"kubeconfig": k.kubeconfig,
		"rbac_rules": len(rbacRules),
	}).Debug("creating pod log reader from kubeconfig (rbac rules ignored)")

	config, err := clientcmd.BuildConfigFromFlags("", k.kubeconfig)
	if err != nil {
		return nil, fmt.Errorf("failed to build config from kubeconfig %s: %w", k.kubeconfig, err)
	}

	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		return nil, fmt.Errorf("failed to create kubernetes clientset: %w", err)
	}

	return newPodLogReader(clientset), nil
}
