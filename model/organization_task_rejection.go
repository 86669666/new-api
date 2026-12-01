package model

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"strings"

	"github.com/QuantumNous/new-api/common"
	"gorm.io/gorm"
)

// OrganizationTaskRejection is the admission authority's final, non-billable
// decision. The authority must durably exclude acceptance of the same ref.
type OrganizationTaskRejection struct {
	Outcome     string
	ChargeID    int64
	BindingHash string
	DecisionID  string
	DecidedAt   int64 // Unix seconds
	Final       bool
	Billable    bool
	Signature   string // lowercase hex, detached Ed25519 signature
}

type OrganizationTaskRejectionRecord struct {
	OrganizationTaskRejection
	Namespace string
	PublicKey string // locally configured verifier at the time of release
}

func (p OrganizationTaskRejection) verifies(namespace string, key ed25519.PublicKey) bool {
	if p.Outcome != "confirmed-not-accepted" || !p.Final || p.Billable || p.ChargeID <= 0 || p.DecidedAt <= 0 ||
		namespace == "" || len(namespace) > 128 || len(key) != ed25519.PublicKeySize || len(p.DecisionID) == 0 || len(p.DecisionID) > 128 ||
		len(p.BindingHash) != 64 || len(p.Signature) != ed25519.SignatureSize*2 {
		return false
	}
	if strings.ContainsFunc(p.DecisionID, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-' || r == ':')
	}) {
		return false
	}
	sig, err := hex.DecodeString(p.Signature)
	if err != nil || hex.EncodeToString(sig) != p.Signature {
		return false
	}
	// UTF-8 JSON array, no whitespace. Encode the namespace as lowercase hex
	// so all signed strings have an unambiguous ASCII representation.
	message, err := common.Marshal([]any{"new-api/org-task/final-rejection/v1", hex.EncodeToString([]byte(namespace)),
		p.ChargeID, p.BindingHash, p.Outcome, p.Final, p.Billable, p.DecisionID, p.DecidedAt})
	return err == nil && ed25519.Verify(key, message, sig)
}

func (lease OrganizationTaskLease) ReleaseRejectedOrganizationTask(ctx context.Context, receipt OrganizationTaskReceipt, proof OrganizationTaskRejection, namespace string, key ed25519.PublicKey) error {
	if !proof.verifies(namespace, key) {
		return ErrOrganizationInvalidInput
	}
	record := OrganizationTaskRejectionRecord{OrganizationTaskRejection: proof, Namespace: namespace, PublicKey: hex.EncodeToString(key)}
	return withLockedOrganizationTask(ctx, receipt, func(tx *gorm.DB, org Organization, wallet *OrganizationWallet, charge *OrganizationCharge, task Task) error {
		if err := lease.check(tx, charge.PolicyHash); err != nil {
			return err
		}
		if proof.ChargeID != charge.ID || proof.BindingHash != charge.BindingHash || charge.DispatchedAt == 0 || task.PrivateData.UpstreamTaskID != "" || charge.Actual != 0 || charge.RefundedAt != 0 {
			return ErrOrganizationConflict
		}
		if charge.State == OrganizationChargeReleased && task.BillingState == TaskBillingSettled && task.Status == TaskStatusFailure &&
			task.PrivateData.OrganizationRejection != nil && *task.PrivateData.OrganizationRejection == record {
			return nil
		}
		if charge.State != OrganizationChargeDispatched || charge.ReleasedAt != 0 || charge.SettledAt != 0 || task.FinishTime != 0 || task.BillingState != organizationTaskDispatched || task.PrivateData.OrganizationRejection != nil {
			return ErrOrganizationConflict
		}
		if err := applyOrganizationChargeTransition(tx, org, wallet, charge, OrganizationChargeDispatched, OrganizationChargeReleased, 0); err != nil {
			return err
		}
		task.PrivateData.OrganizationRejection = &record
		return writeOrganizationTask(tx, task, map[string]any{"private_data": task.PrivateData, "billing_state": TaskBillingSettled,
			"status": TaskStatusFailure, "progress": "100%", "finish_time": organizationNow().Unix()})
	})
}
