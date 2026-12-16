package policy

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/rancher/k3k/pkg/apis/k3k.io/v1beta1"
)

func TestCleanupNamespaces_UnboundNamespace(t *testing.T) {
	namespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "test-ns"}}
	cluster := &v1beta1.Cluster{
		ObjectMeta: metav1.ObjectMeta{Name: "cluster", Namespace: "test-ns"},
		Status:     v1beta1.ClusterStatus{Policy: &v1beta1.AppliedPolicy{Name: "vcp-a"}},
	}

	vcpA := managedResources("test-ns", "vcp-a")
	vcpB := managedResources("test-ns", "vcp-b")
	user := unmanagedResources("test-ns", "user")

	cl := newFakeClient(t, namespace, cluster)
	createAll(t, cl, vcpA, vcpB, user)

	reconciler := &VirtualClusterPolicyReconciler{Client: cl}
	require.NoError(t, reconciler.cleanupNamespaces(t.Context()))

	var got v1beta1.Cluster
	require.NoError(t, cl.Get(t.Context(), client.ObjectKeyFromObject(cluster), &got))
	assert.Nil(t, got.Status.Policy)

	assertDeleted(t, cl, vcpA...)
	assertDeleted(t, cl, vcpB...)
	assertExists(t, cl, user...)
}

func TestCleanupNamespaces_BoundToDeletedPolicy(t *testing.T) {
	namespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name:   "test-ns",
		Labels: map[string]string{PolicyNameLabelKey: "vcp-a"},
	}}
	cluster := &v1beta1.Cluster{
		ObjectMeta: metav1.ObjectMeta{Name: "cluster", Namespace: "test-ns"},
		Status:     v1beta1.ClusterStatus{Policy: &v1beta1.AppliedPolicy{Name: "vcp-a"}},
	}

	vcpB := managedResources("test-ns", "vcp-b")
	user := unmanagedResources("test-ns", "user")

	cl := newFakeClient(t, namespace, cluster)
	createAll(t, cl, vcpB, user)

	reconciler := &VirtualClusterPolicyReconciler{Client: cl}
	require.NoError(t, reconciler.cleanupNamespaces(t.Context()))

	var got v1beta1.Cluster
	require.NoError(t, cl.Get(t.Context(), client.ObjectKeyFromObject(cluster), &got))
	assert.Nil(t, got.Status.Policy)

	assertDeleted(t, cl, vcpB...)
	assertExists(t, cl, user...)
}

func TestCleanupNamespaces_BoundToExistingPolicy(t *testing.T) {
	namespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name:   "test-ns",
		Labels: map[string]string{PolicyNameLabelKey: "vcp-a"},
	}}
	policy := &v1beta1.VirtualClusterPolicy{ObjectMeta: metav1.ObjectMeta{Name: "vcp-a"}}
	appliedPolicy := &v1beta1.AppliedPolicy{Name: "vcp-a"}
	cluster := &v1beta1.Cluster{
		ObjectMeta: metav1.ObjectMeta{Name: "cluster", Namespace: "test-ns"},
		Status:     v1beta1.ClusterStatus{Policy: appliedPolicy},
	}

	vcpA := managedResources("test-ns", "vcp-a")
	vcpB := managedResources("test-ns", "vcp-b")
	user := unmanagedResources("test-ns", "user")

	cl := newFakeClient(t, namespace, policy, cluster)
	createAll(t, cl, vcpA, vcpB, user)

	reconciler := &VirtualClusterPolicyReconciler{Client: cl}
	require.NoError(t, reconciler.cleanupNamespaces(t.Context()))

	var got v1beta1.Cluster
	require.NoError(t, cl.Get(t.Context(), client.ObjectKeyFromObject(cluster), &got))
	assert.Equal(t, appliedPolicy, got.Status.Policy)

	assertExists(t, cl, vcpA...)
	assertDeleted(t, cl, vcpB...)
	assertExists(t, cl, user...)
}

func newFakeClient(t *testing.T, objs ...client.Object) client.Client {
	t.Helper()

	scheme := runtime.NewScheme()
	require.NoError(t, corev1.AddToScheme(scheme))
	require.NoError(t, networkingv1.AddToScheme(scheme))
	require.NoError(t, v1beta1.AddToScheme(scheme))

	return fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(objs...).
		WithStatusSubresource(&v1beta1.Cluster{}).
		Build()
}

func createAll(t *testing.T, cl client.Client, groups ...[]client.Object) {
	t.Helper()

	for _, group := range groups {
		for _, obj := range group {
			require.NoError(t, cl.Create(t.Context(), obj))
		}
	}
}

func managedResources(namespace, policyName string) []client.Object {
	return policyResources(namespace, policyName, map[string]string{
		ManagedByLabelKey:  VirtualPolicyControllerName,
		PolicyNameLabelKey: policyName,
	})
}

func unmanagedResources(namespace, name string) []client.Object {
	return policyResources(namespace, name, nil)
}

func policyResources(namespace, name string, labels map[string]string) []client.Object {
	objectMeta := metav1.ObjectMeta{GenerateName: name + "-", Namespace: namespace, Labels: labels}

	return []client.Object{
		&networkingv1.NetworkPolicy{ObjectMeta: objectMeta},
		&networkingv1.NetworkPolicy{ObjectMeta: objectMeta},
		&corev1.ResourceQuota{ObjectMeta: objectMeta},
		&corev1.ResourceQuota{ObjectMeta: objectMeta},
		&corev1.LimitRange{ObjectMeta: objectMeta},
		&corev1.LimitRange{ObjectMeta: objectMeta},
	}
}

func assertDeleted(t *testing.T, cl client.Client, objs ...client.Object) {
	t.Helper()

	for _, obj := range objs {
		err := cl.Get(t.Context(), client.ObjectKeyFromObject(obj), obj.DeepCopyObject().(client.Object))
		assert.Truef(t, apierrors.IsNotFound(err), "expected %T %s to be deleted, got: %v", obj, obj.GetName(), err)
	}
}

func assertExists(t *testing.T, cl client.Client, objs ...client.Object) {
	t.Helper()

	for _, obj := range objs {
		err := cl.Get(t.Context(), client.ObjectKeyFromObject(obj), obj.DeepCopyObject().(client.Object))
		assert.NoErrorf(t, err, "expected %T %s to exist", obj, obj.GetName())
	}
}
