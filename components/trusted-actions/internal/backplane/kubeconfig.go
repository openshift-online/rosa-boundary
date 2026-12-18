package backplane

import (
	"context"
	"fmt"

	"github.com/sirupsen/logrus"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

var _ ClientProvider = (*KubeconfigProvider)(nil)

type KubeconfigProvider struct {
	logger     *logrus.Logger
	kubeconfig string
}

func NewKubeconfigProvider(logger *logrus.Logger, kubeconfigPath string) *KubeconfigProvider {
	return &KubeconfigProvider{
		logger:     logger,
		kubeconfig: kubeconfigPath,
	}
}

// restConfig loads the local kubeconfig for creating what. The RBAC rules are
// logged but not enforced: this provider is for local development only.
func (k *KubeconfigProvider) restConfig(clusterID, what string, rbacRules []RBACRule) (*rest.Config, error) {
	k.logger.WithFields(logrus.Fields{
		"cluster_id": clusterID,
		"kubeconfig": k.kubeconfig,
		"rbac_rules": len(rbacRules),
	}).Debug("creating " + what + " from kubeconfig (rbac rules ignored)")
	config, err := clientcmd.BuildConfigFromFlags("", k.kubeconfig)
	if err != nil {
		return nil, fmt.Errorf("failed to build config from kubeconfig %s: %w", k.kubeconfig, err)
	}
	return config, nil
}

func (k *KubeconfigProvider) GetClient(_ context.Context, clusterID, _ string, rbacRules []RBACRule) (dynamic.Interface, error) {
	config, err := k.restConfig(clusterID, "dynamic client", rbacRules)
	if err != nil {
		return nil, err
	}

	client, err := dynamic.NewForConfig(config)
	if err != nil {
		return nil, fmt.Errorf("failed to create dynamic client: %w", err)
	}

	return client, nil
}

func (k *KubeconfigProvider) GetPodExecutor(_ context.Context, clusterID, _ string, rbacRules []RBACRule) (PodExecutor, error) {
	config, err := k.restConfig(clusterID, "pod executor", rbacRules)
	if err != nil {
		return nil, err
	}

	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		return nil, fmt.Errorf("failed to create kubernetes clientset: %w", err)
	}

	return &podExecutor{config: config, clientset: clientset}, nil
}
