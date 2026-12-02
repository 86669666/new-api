package service

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"time"
	"unicode/utf8"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
)

// OrganizationTaskPolicy pins one server-owned adapter and payer.
type OrganizationTaskPolicy struct {
	RejectionNamespace string
	RejectionPublicKey ed25519.PublicKey
	OrganizationID     int64
	ActorUserID        int
	AdapterID          string
	Model              string
	MaxUnits           int64
	QuotaPerUnit       int64
	Timeout            time.Duration
	ArtifactSets       bool
	Submit             func(context.Context, OrganizationWalletSyncDispatch) (OrganizationTaskAcceptance, error)
	Lookup             func(context.Context, int64) (OrganizationTaskLookupResult, error)
	Poll               func(context.Context, OrganizationTaskQuery) (OrganizationTaskOutcome, error)
}

// Matches counts all original acceptances for this namespace and charge.
type OrganizationTaskLookupResult struct {
	Rejection   *model.OrganizationTaskRejection `json:"-"`
	ChargeID    int64
	BindingHash string
	UpstreamID  string
	Matches     int
}

type OrganizationTaskAcceptance struct {
	ChargeID   int64
	UpstreamID string
}

type OrganizationTaskQuery struct {
	ChargeID   int64
	UpstreamID string
}

type OrganizationTaskOutcome struct {
	ChargeID   int64
	UpstreamID string
	Terminal   bool
	NoCharge   bool
	Units      *int64
	Artifact   []byte
	Artifacts  [][]byte `json:",omitempty"`
}

func (p OrganizationTaskPolicy) Digest() (string, error) {
	if p.OrganizationID <= 0 || p.ActorUserID <= 0 || p.AdapterID == "" || p.Model == "" || p.Submit == nil || p.Poll == nil ||
		p.Timeout <= 0 || p.Timeout > 30*time.Second || p.MaxUnits <= 0 || p.QuotaPerUnit <= 0 || p.MaxUnits > math.MaxInt32/p.QuotaPerUnit {
		return "", model.ErrOrganizationForbidden
	}
	protocol := "organization-task/v1"
	if p.ArtifactSets {
		// Workers without file-set support cannot claim tasks of this policy.
		protocol = "organization-task/v2"
	}
	data, err := common.Marshal([]any{protocol, p.OrganizationID, p.ActorUserID, p.AdapterID, p.Model,
		p.MaxUnits, p.QuotaPerUnit, p.Timeout})
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:]), nil
}

// AcceptsSubmissionsFor identifies the fixed submitter of an enabled task route.
func (p *OrganizationTaskPolicy) AcceptsSubmissionsFor(orgID int64, userID int) bool {
	return p != nil && p.OrganizationID == orgID && p.ActorUserID == userID
}

// ReservationQuota returns the hold for a policy validated by Digest.
func (p OrganizationTaskPolicy) ReservationQuota() int64 {
	return p.MaxUnits * p.QuotaPerUnit
}

func SubmitOrganizationWalletTask(ctx context.Context, actor AuthIdentity, orgID int64, key, input string, policy OrganizationTaskPolicy) (model.OrganizationTaskReceipt, error) {
	var zero model.OrganizationTaskReceipt
	hash, err := policy.Digest()
	if err != nil {
		return zero, err
	}
	if !policy.AcceptsSubmissionsFor(orgID, actor.UserID) {
		return zero, model.ErrOrganizationForbidden
	}
	if input == "" || len(input) > 4096 || !utf8.ValidString(input) {
		return zero, model.ErrOrganizationInvalidInput
	}
	requestHash := sha256.Sum256([]byte(input))
	req := model.OrganizationChargeRequest{OrganizationID: orgID, RequestKey: key, PolicyHash: hash, RequestHash: hex.EncodeToString(requestHash[:]),
		QuotaPerUnit: policy.QuotaPerUnit, Reserve: policy.ReservationQuota()}
	task, err := model.ReserveOrganizationTask(ctx, actor, req)
	if err != nil || task.Charge.State != model.OrganizationChargeReserved {
		return task, err
	}
	dispatch, granted, err := model.DispatchOrganizationTask(ctx, actor, req)
	if err != nil {
		return zero, errors.Join(err, model.CancelUnsentOrganizationTask(context.WithoutCancel(ctx), task))
	}
	if !granted {
		return dispatch, nil
	}
	callCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), policy.Timeout)
	submission := OrganizationWalletSyncDispatch{ChargeID: dispatch.Charge.ID, Model: policy.Model, Text: input, MaxUnits: policy.MaxUnits}
	if policy.Lookup != nil {
		submission.BindingHash = dispatch.Charge.BindingHash
	}
	ack, err := policy.Submit(callCtx, submission)
	expired := organizationTaskCallExpired(callCtx)
	cancel()
	if err != nil || expired || ack.ChargeID != dispatch.Charge.ID || ack.UpstreamID == "" {
		return zero, ErrOrganizationChargeUnconfirmed
	}
	if err := model.RecordOrganizationTaskHandle(context.WithoutCancel(ctx), dispatch, ack.UpstreamID); err != nil {
		return zero, err
	}
	// Revalidate the caller after the upstream wait. Only an active member
	// may receive the public task identity; background polling is independent.
	return model.ReserveOrganizationTask(ctx, actor, req)
}

func PollOrganizationWalletTasks(ctx context.Context, policy OrganizationTaskPolicy, lease model.OrganizationTaskLease) error {
	hash, err := policy.Digest()
	if err != nil {
		return err
	}
	result := lease.ReconcileUnsentOrganizationTasks(ctx, policy.OrganizationID, policy.ActorUserID, hash)
	through, err := model.OrganizationTaskPollHighWater(ctx, policy.OrganizationID, policy.ActorUserID, hash, policy.Lookup != nil)
	if err != nil {
		return errors.Join(result, err)
	}
	for after := int64(0); after < through; {
		tasks, next, err := model.PendingOrganizationTasks(ctx, policy.OrganizationID, policy.ActorUserID, hash, after, through, policy.Lookup != nil)
		if err != nil {
			return errors.Join(result, err)
		}
		if next == 0 {
			break
		}
		for _, task := range tasks {
			if err := ctx.Err(); err != nil {
				return errors.Join(result, err)
			}
			if err := pollOrganizationWalletTask(ctx, policy, task, lease); err != nil {
				result = errors.Join(result, err)
			}
		}
		after = next
	}
	return result
}

func pollOrganizationWalletTask(ctx context.Context, policy OrganizationTaskPolicy, task model.OrganizationTaskReceipt, lease model.OrganizationTaskLease) error {
	if task.UpstreamID == "" {
		if policy.Lookup == nil {
			return ErrOrganizationChargeUnconfirmed
		}
		lookupCtx, cancel := context.WithTimeout(ctx, policy.Timeout)
		receipt, err := policy.Lookup(lookupCtx, task.Charge.ID)
		expired := organizationTaskCallExpired(lookupCtx)
		cancel()
		if err != nil || expired {
			return ErrOrganizationChargeUnconfirmed
		}
		if receipt.Rejection != nil {
			if receipt.Matches != 0 || receipt.UpstreamID != "" || receipt.BindingHash != "" || receipt.ChargeID != 0 {
				return ErrOrganizationChargeUnconfirmed
			}
			return lease.ReleaseRejectedOrganizationTask(ctx, task, *receipt.Rejection, policy.RejectionNamespace, policy.RejectionPublicKey)
		}
		if receipt.Matches != 1 || receipt.ChargeID != task.Charge.ID ||
			len(task.Charge.BindingHash) != 64 || receipt.BindingHash != task.Charge.BindingHash {
			return ErrOrganizationChargeUnconfirmed
		}
		if err := lease.RecoverOrganizationTaskHandle(ctx, task, receipt.UpstreamID); err != nil {
			return err
		}
		task.UpstreamID = receipt.UpstreamID
	}
	callCtx, cancel := context.WithTimeout(ctx, policy.Timeout)
	out, err := policy.Poll(callCtx, OrganizationTaskQuery{ChargeID: task.Charge.ID, UpstreamID: task.UpstreamID})
	expired := organizationTaskCallExpired(callCtx)
	cancel()
	if err != nil || expired || out.ChargeID != task.Charge.ID || out.UpstreamID != task.UpstreamID {
		return ErrOrganizationChargeUnconfirmed
	}
	if !out.Terminal {
		if len(out.Artifact) != 0 || out.Artifacts != nil {
			return ErrOrganizationChargeUnconfirmed
		}
		return nil
	}
	if task.Charge.QuotaPerUnit <= 0 || out.NoCharge == (out.Units != nil) ||
		out.Units != nil && (*out.Units < 0 || *out.Units > task.Charge.Reserved/task.Charge.QuotaPerUnit) ||
		len(out.Artifact) > model.OrganizationTaskResultMaxBytes || out.NoCharge && len(out.Artifact) != 0 {
		return ErrOrganizationChargeUnconfirmed
	}
	var actual int64
	if out.Units != nil {
		actual = *out.Units * task.Charge.QuotaPerUnit
	}
	if out.Artifacts != nil {
		if !policy.ArtifactSets || out.NoCharge || len(out.Artifact) != 0 {
			return ErrOrganizationChargeUnconfirmed
		}
		err := lease.FinishOrganizationTaskFiles(context.WithoutCancel(ctx), task, actual, out.Artifacts)
		if errors.Is(err, model.ErrOrganizationInvalidInput) {
			return ErrOrganizationChargeUnconfirmed
		}
		return err
	}
	return lease.FinishOrganizationTask(context.WithoutCancel(ctx), task, actual, out.NoCharge, out.Artifact)
}

func organizationTaskCallExpired(ctx context.Context) bool {
	deadline, _ := ctx.Deadline()
	return ctx.Err() != nil || !time.Now().Before(deadline)
}
