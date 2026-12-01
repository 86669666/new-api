package model

import (
	"bytes"
	"context"
	"errors"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/QuantumNous/new-api/common"
	"gorm.io/gorm"
)

const (
	OrganizationTaskBillingProtocol = 2
	OrganizationTaskResultKey       = "result"
	OrganizationTaskResultMaxBytes  = 64 << 10
	organizationTaskDispatched      = "dispatched"
	organizationTaskIntentAge       = 2 * time.Minute
)

func organizationTaskBillingRef(chargeID int64) string {
	return "organization-charge-" + strconv.FormatInt(chargeID, 10)
}

// OrganizationTaskLease identifies one claimed scheduler run; the policy is
// taken from the locked charge, never from a receipt supplied by the adapter.
type OrganizationTaskLease struct {
	TaskID   string
	RunnerID string
}

func OrganizationTaskPollType(policyHash string) string {
	// System task types and lock keys are limited to 64 characters.
	return "org_task_poll_" + policyHash[:min(len(policyHash), 48)]
}

func (lease OrganizationTaskLease) check(tx *gorm.DB, policyHash string) error {
	if lease.TaskID == "" || lease.RunnerID == "" || len(policyHash) != 64 {
		return ErrSystemTaskLockLost
	}
	var lock SystemTaskLock
	err := lockForUpdate(tx).Where("type = ?", OrganizationTaskPollType(policyHash)).Take(&lock).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return ErrSystemTaskLockLost
	}
	if err != nil {
		return err
	}
	if lock.TaskID != lease.TaskID || lock.LockedBy != lease.RunnerID || lock.LockedUntil < common.GetTimestamp() {
		return ErrSystemTaskLockLost
	}
	return nil
}

type OrganizationTaskReceipt struct {
	Charge     OrganizationCharge
	TaskRowID  int64
	PublicID   string
	UpstreamID string
	Status     TaskStatus
}

func organizationTaskReceipt(charge OrganizationCharge, task Task) OrganizationTaskReceipt {
	return OrganizationTaskReceipt{Charge: charge, TaskRowID: task.ID, PublicID: task.TaskID,
		UpstreamID: task.PrivateData.UpstreamTaskID, Status: task.Status}
}

func organizationTaskQuery(db *gorm.DB, charge OrganizationCharge) *gorm.DB {
	return db.Where("billing_ref = ? AND organization_id = ? AND user_id = ? AND billing_protocol = ? AND billing_progress = ?",
		organizationTaskBillingRef(charge.ID), charge.OrganizationID, charge.ActorUserID, OrganizationTaskBillingProtocol, charge.PolicyHash)
}

// ReserveOrganizationTask creates the task and reserves the wallet in the same
// transaction. Existing matches never create another task or reserve.
func ReserveOrganizationTask(ctx context.Context, actor AuthSessionIdentity, req OrganizationChargeRequest) (OrganizationTaskReceipt, error) {
	var receipt OrganizationTaskReceipt
	if req.Reserve > math.MaxInt32 {
		return receipt, ErrOrganizationInvalidInput
	}
	err := withOrganizationChargeAdmission(ctx, actor, req, func(s *organizationState, wallet *OrganizationWallet, charge *OrganizationCharge) error {
		var task Task
		if charge.ID == 0 {
			if err := reserveOrganizationCharge(s, wallet, charge); err != nil {
				return err
			}
			ref := organizationTaskBillingRef(charge.ID)
			task = Task{OrganizationID: charge.OrganizationID, UserId: charge.ActorUserID,
				TaskID: common.NewRequestId(), Platform: "organization-task", Action: "submit", SubmitTime: charge.CreatedAt,
				Status: TaskStatusUnknown, Progress: "0%", BillingRef: &ref, BillingProtocol: OrganizationTaskBillingProtocol,
				BillingState: TaskBillingIntent, BillingProgress: charge.PolicyHash, BillingRevision: 1}
			if err := s.tx.Create(&task).Error; err != nil {
				return err
			}
		} else if err := organizationTaskQuery(s.tx, *charge).First(&task).Error; err != nil {
			return err
		}
		receipt = organizationTaskReceipt(*charge, task)
		return nil
	})
	return receipt, err
}

func DispatchOrganizationTask(ctx context.Context, actor AuthSessionIdentity, req OrganizationChargeRequest) (OrganizationTaskReceipt, bool, error) {
	var receipt OrganizationTaskReceipt
	var granted bool
	err := withOrganizationChargeAdmission(ctx, actor, req, func(s *organizationState, wallet *OrganizationWallet, charge *OrganizationCharge) error {
		if charge.ID == 0 {
			return ErrOrganizationNotFound
		}
		var task Task
		if err := organizationTaskQuery(lockForUpdate(s.tx), *charge).First(&task).Error; err != nil {
			return err
		}
		if charge.State == OrganizationChargeReserved {
			if task.BillingState != TaskBillingIntent {
				return ErrOrganizationConflict
			}
			var err error
			granted, err = dispatchOrganizationCharge(s.tx, wallet, charge)
			if err != nil {
				return err
			}
			if err := writeOrganizationTask(s.tx, task, map[string]any{"billing_state": organizationTaskDispatched}); err != nil {
				return err
			}
		}
		receipt = organizationTaskReceipt(*charge, task)
		return nil
	})
	return receipt, granted && err == nil, err
}

func withLockedOrganizationTask(ctx context.Context, receipt OrganizationTaskReceipt, run func(*gorm.DB, Organization, *OrganizationWallet, *OrganizationCharge, Task) error) error {
	return withLockedOrganizationCharge(ctx, receipt.Charge, func(tx *gorm.DB, org Organization, wallet *OrganizationWallet, charge *OrganizationCharge) error {
		var task Task
		if err := organizationTaskQuery(lockForUpdate(tx), *charge).Where("id = ? AND task_id = ?", receipt.TaskRowID, receipt.PublicID).First(&task).Error; err != nil {
			return err
		}
		return run(tx, org, wallet, charge, task)
	})
}

func writeOrganizationTask(tx *gorm.DB, task Task, updates map[string]any) error {
	updates["billing_revision"] = task.BillingRevision + 1
	updates["updated_at"] = organizationNow().Unix()
	return organizationCAS(tx.Model(&Task{}).Where("id = ? AND billing_protocol = ? AND billing_revision = ? AND billing_state = ?",
		task.ID, OrganizationTaskBillingProtocol, task.BillingRevision, task.BillingState).Updates(updates))
}

// RecordOrganizationTaskHandle binds a confirmed acceptance to the task. A
// dispatch with an unknown handle stays held and is never selected for polling.
func RecordOrganizationTaskHandle(ctx context.Context, receipt OrganizationTaskReceipt, upstreamID string) error {
	return recordOrganizationTaskHandle(ctx, receipt, upstreamID, nil)
}

func (lease OrganizationTaskLease) RecoverOrganizationTaskHandle(ctx context.Context, receipt OrganizationTaskReceipt, upstreamID string) error {
	return recordOrganizationTaskHandle(ctx, receipt, upstreamID, &lease)
}

func recordOrganizationTaskHandle(ctx context.Context, receipt OrganizationTaskReceipt, upstreamID string, lease *OrganizationTaskLease) error {
	if upstreamID == "" || len(upstreamID) > 128 || strings.ContainsAny(upstreamID, "\x00\r\n") {
		return ErrOrganizationInvalidInput
	}
	return withLockedOrganizationTask(ctx, receipt, func(tx *gorm.DB, _ Organization, _ *OrganizationWallet, charge *OrganizationCharge, task Task) error {
		if lease != nil {
			if err := lease.check(tx, charge.PolicyHash); err != nil {
				return err
			}
		}
		if task.PrivateData.UpstreamTaskID == upstreamID && (task.BillingState == TaskBillingReady && charge.State == OrganizationChargeDispatched ||
			task.BillingState == TaskBillingSettled && (charge.State == OrganizationChargeSettled || charge.State == OrganizationChargeReleased)) {
			return nil
		}
		if charge.State != OrganizationChargeDispatched || task.BillingState != organizationTaskDispatched || task.PrivateData.UpstreamTaskID != "" {
			return ErrOrganizationConflict
		}
		task.PrivateData.UpstreamTaskID = upstreamID
		return writeOrganizationTask(tx, task, map[string]any{"private_data": task.PrivateData,
			"billing_state": TaskBillingReady, "status": TaskStatusSubmitted, "start_time": organizationNow().Unix()})
	})
}

func organizationTaskWorkQuery(ctx context.Context, orgID int64, actorID int, policyHash string, states ...string) *gorm.DB {
	return DB.WithContext(ctx).Model(&Task{}).Where("organization_id = ? AND user_id = ? AND billing_protocol = ? AND billing_state IN ? AND billing_progress = ?",
		orgID, actorID, OrganizationTaskBillingProtocol, states, policyHash)
}

func organizationTaskPollStates(lookup bool) []string {
	if lookup {
		return []string{TaskBillingReady, organizationTaskDispatched}
	}
	return []string{TaskBillingReady}
}

// HasOrganizationTaskWork selects only work the configured worker can advance.
func HasOrganizationTaskWork(ctx context.Context, orgID int64, actorID int, policyHash string, lookup bool) (bool, error) {
	var ids []int64
	expiredAt := organizationNow().Add(-organizationTaskIntentAge).Unix()
	err := DB.WithContext(ctx).Model(&Task{}).
		Where("organization_id = ? AND user_id = ? AND billing_protocol = ? AND billing_progress = ?",
			orgID, actorID, OrganizationTaskBillingProtocol, policyHash).
		Where("(billing_state IN ? OR (billing_state = ? AND submit_time > 0 AND submit_time <= ?))",
			organizationTaskPollStates(lookup), TaskBillingIntent, expiredAt).
		Limit(1).Pluck("id", &ids).Error
	return len(ids) != 0, err
}

func OrganizationTaskPollHighWater(ctx context.Context, orgID int64, actorID int, policyHash string, lookup bool) (int64, error) {
	var id int64
	err := organizationTaskWorkQuery(ctx, orgID, actorID, policyHash, organizationTaskPollStates(lookup)...).Select("COALESCE(MAX(id), 0)").Scan(&id).Error
	return id, err
}

// PendingOrganizationTasks paginates within a fixed pass so older unfinished
// work cannot starve newer tasks. The cursor follows queried rows even when
// another worker settles a row during this read.
func PendingOrganizationTasks(ctx context.Context, orgID int64, actorID int, policyHash string, after, through int64, lookup bool) ([]OrganizationTaskReceipt, int64, error) {
	db := DB.WithContext(ctx)
	var tasks []Task
	err := organizationTaskWorkQuery(ctx, orgID, actorID, policyHash, organizationTaskPollStates(lookup)...).Where("id > ? AND id <= ?", after, through).
		Order("id").Limit(20).Find(&tasks).Error
	if err != nil || len(tasks) == 0 {
		return nil, 0, err
	}
	receipts := make([]OrganizationTaskReceipt, 0, len(tasks))
	for _, task := range tasks {
		if (task.PrivateData.UpstreamTaskID == "") != (task.BillingState == organizationTaskDispatched) {
			return nil, 0, ErrOrganizationConflict
		}
		charge, err := organizationTaskCharge(db, task)
		if err != nil {
			return nil, 0, err
		}
		if charge.State == OrganizationChargeDispatched {
			receipts = append(receipts, organizationTaskReceipt(charge, task))
		}
	}
	return receipts, tasks[len(tasks)-1].ID, nil
}

func organizationTaskCharge(db *gorm.DB, task Task) (OrganizationCharge, error) {
	var charge OrganizationCharge
	if task.BillingRef == nil {
		return charge, ErrOrganizationConflict
	}
	raw, ok := strings.CutPrefix(*task.BillingRef, "organization-charge-")
	id, err := strconv.ParseInt(raw, 10, 64)
	if !ok || err != nil || id <= 0 || *task.BillingRef != organizationTaskBillingRef(id) {
		return charge, ErrOrganizationConflict
	}
	err = db.Where("id = ? AND organization_id = ? AND actor_user_id = ? AND policy_hash = ?",
		id, task.OrganizationID, task.UserId, task.BillingProgress).First(&charge).Error
	return charge, err
}

// ReconcileUnsentOrganizationTasks recovers only expired reservations for the
// configured worker. A durable dispatch claim is never expired by this pass.
func (lease OrganizationTaskLease) ReconcileUnsentOrganizationTasks(ctx context.Context, orgID int64, actorID int, policyHash string) error {
	expiredAt := organizationNow().Add(-organizationTaskIntentAge).Unix()
	query := organizationTaskWorkQuery(ctx, orgID, actorID, policyHash, TaskBillingIntent).
		Where("submit_time > 0 AND submit_time <= ?", expiredAt).Session(&gorm.Session{})
	var through int64
	if err := query.Select("COALESCE(MAX(id), 0)").Scan(&through).Error; err != nil {
		return err
	}
	var result error
	for after := int64(0); after < through; {
		var tasks []Task
		err := query.Where("id > ? AND id <= ?", after, through).Order("id").Limit(20).Find(&tasks).Error
		if err != nil || len(tasks) == 0 {
			return errors.Join(result, err)
		}
		for _, task := range tasks {
			charge, err := organizationTaskCharge(DB.WithContext(ctx), task)
			if err == nil {
				err = cancelUnsentOrganizationTask(ctx, organizationTaskReceipt(charge, task), expiredAt, lease)
			}
			if err != nil {
				result = errors.Join(result, err)
			}
		}
		after = tasks[len(tasks)-1].ID
	}
	return result
}

func CancelUnsentOrganizationTask(ctx context.Context, receipt OrganizationTaskReceipt) error {
	return cancelUnsentOrganizationTask(ctx, receipt, 0, OrganizationTaskLease{})
}

func cancelUnsentOrganizationTask(ctx context.Context, receipt OrganizationTaskReceipt, expiredAt int64, lease OrganizationTaskLease) error {
	return withLockedOrganizationTask(ctx, receipt, func(tx *gorm.DB, org Organization, wallet *OrganizationWallet, charge *OrganizationCharge, task Task) error {
		if expiredAt != 0 {
			if err := lease.check(tx, charge.PolicyHash); err != nil {
				return err
			}
			if task.SubmitTime <= 0 || task.SubmitTime > expiredAt {
				return nil
			}
			if task.BillingState != TaskBillingIntent && charge.DispatchedAt != 0 ||
				task.BillingState == TaskBillingCancelled && charge.State == OrganizationChargeReleased && charge.DispatchedAt == 0 {
				return nil
			}
			if task.SubmitTime != charge.CreatedAt {
				return ErrOrganizationConflict
			}
		}
		if task.BillingState == TaskBillingIntent {
			if charge.State != OrganizationChargeReserved || charge.DispatchedAt != 0 || task.PrivateData.UpstreamTaskID != "" {
				return ErrOrganizationConflict
			}
			if err := applyOrganizationChargeTransition(tx, org, wallet, charge, OrganizationChargeReserved, OrganizationChargeReleased, 0); err != nil {
				return err
			}
			return writeOrganizationTask(tx, task, map[string]any{"billing_state": TaskBillingCancelled, "status": TaskStatusFailure,
				"progress": "100%", "finish_time": organizationNow().Unix()})
		}
		if task.BillingState == TaskBillingCancelled && charge.State == OrganizationChargeReleased && charge.DispatchedAt == 0 {
			return nil
		}
		return ErrOrganizationConflict
	})
}

// FinishOrganizationTask publishes the public terminal status and the charge
// transition as one commit, through the original wallet even after revocation.
func (lease OrganizationTaskLease) FinishOrganizationTask(ctx context.Context, receipt OrganizationTaskReceipt, actual int64, noCharge bool, artifact []byte) error {
	return lease.finishOrganizationTask(ctx, receipt, actual, noCharge, artifact, nil)
}

func (lease OrganizationTaskLease) FinishOrganizationTaskFiles(ctx context.Context, receipt OrganizationTaskReceipt, actual int64, files [][]byte) error {
	if len(files) == 0 || len(files) > OrganizationTaskFileMaxCount {
		return ErrOrganizationInvalidInput
	}
	return lease.finishOrganizationTask(ctx, receipt, actual, false, nil, files)
}

func (lease OrganizationTaskLease) finishOrganizationTask(ctx context.Context, receipt OrganizationTaskReceipt, actual int64, noCharge bool, artifact []byte, files [][]byte) error {
	if actual < 0 || actual > math.MaxInt32 || len(artifact) > OrganizationTaskResultMaxBytes || noCharge && (actual != 0 || len(artifact) != 0) {
		return ErrOrganizationInvalidInput
	}
	refs := make([]OrganizationTaskFileRef, 0, len(files))
	var total int
	for _, file := range files {
		total += len(file)
		if len(file) == 0 || len(file) > OrganizationTaskFileMaxBytes || total > OrganizationTaskFilesMaxBytes {
			return ErrOrganizationInvalidInput
		}
		refs = append(refs, organizationTaskFileRef(file))
	}
	return withLockedOrganizationTask(ctx, receipt, func(tx *gorm.DB, org Organization, wallet *OrganizationWallet, charge *OrganizationCharge, task Task) error {
		if err := lease.check(tx, charge.PolicyHash); err != nil {
			return err
		}
		if receipt.UpstreamID == "" || task.PrivateData.UpstreamTaskID != receipt.UpstreamID ||
			(task.BillingState != TaskBillingReady && task.BillingState != TaskBillingSettled) {
			return ErrOrganizationConflict
		}
		target, status := OrganizationChargeSettled, TaskStatus(TaskStatusSuccess)
		if noCharge {
			target, status = OrganizationChargeReleased, TaskStatus(TaskStatusFailure)
		}
		if task.BillingState == TaskBillingSettled && (task.Status != status || int64(task.Quota) != actual ||
			charge.State != target || !bytes.Equal(task.PrivateData.OrganizationResult, artifact) ||
			!slices.Equal(task.PrivateData.OrganizationFiles, refs)) {
			return ErrOrganizationConflict
		}
		if len(refs) != 0 && task.BillingState == TaskBillingSettled {
			var count int64
			if err := task.organizationTaskFiles(tx).Count(&count).Error; err != nil {
				return err
			}
			if count != int64(len(files)) {
				return ErrOrganizationConflict
			}
			for index, file := range files {
				stored, err := task.loadOrganizationTaskFile(tx, index+1)
				if errors.Is(err, ErrOrganizationNotFound) || err == nil && !bytes.Equal(stored, file) {
					return ErrOrganizationConflict
				}
				if err != nil {
					return err
				}
			}
		}
		if err := applyOrganizationChargeTransition(tx, org, wallet, charge, OrganizationChargeDispatched, target, actual); err != nil {
			return err
		}
		if task.BillingState == TaskBillingSettled {
			return nil
		}
		for index, file := range files {
			row := OrganizationTaskFile{OrganizationID: task.OrganizationID, TaskRowID: task.ID, Position: index + 1, Data: file}
			if err := tx.Create(&row).Error; err != nil {
				return err
			}
		}
		task.PrivateData.OrganizationResult = artifact
		task.PrivateData.OrganizationFiles = refs
		return writeOrganizationTask(tx, task, map[string]any{"billing_state": TaskBillingSettled, "status": status, "quota": actual, "private_data": task.PrivateData,
			"progress": "100%", "finish_time": organizationNow().Unix()})
	})
}

// OrganizationArtifact returns bytes only from the atomic successful terminal state.
func (task *Task) OrganizationArtifact() []byte {
	if !task.organizationTaskSuccess() || len(task.PrivateData.OrganizationFiles) != 0 ||
		len(task.PrivateData.OrganizationResult) > OrganizationTaskResultMaxBytes {
		return nil
	}
	return task.PrivateData.OrganizationResult
}

func (task *Task) organizationTaskSuccess() bool {
	return task.BillingProtocol == OrganizationTaskBillingProtocol && task.OrganizationID > 0 &&
		task.BillingState == TaskBillingSettled && task.Status == TaskStatusSuccess && !task.PrivateData.ResultDiscarded
}
