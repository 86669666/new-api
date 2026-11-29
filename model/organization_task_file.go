package model

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"gorm.io/gorm"
)

const (
	OrganizationTaskFileMaxCount  = 4
	OrganizationTaskFileMaxBytes  = 2 << 20
	OrganizationTaskFilesMaxBytes = 4 << 20
)

// OrganizationTaskFile stores one immutable output outside the task row.
type OrganizationTaskFile struct {
	ID             int64  `gorm:"primaryKey"`
	OrganizationID int64  `gorm:"not null;uniqueIndex:uq_org_task_file,priority:1"`
	TaskRowID      int64  `gorm:"not null;uniqueIndex:uq_org_task_file,priority:2"`
	Position       int    `gorm:"not null;uniqueIndex:uq_org_task_file,priority:3"`
	Data           []byte `json:"-" gorm:"not null"`
}

type OrganizationTaskFileRef struct {
	Bytes  int    `json:"bytes"`
	SHA256 string `json:"sha256"`
}

func organizationTaskFileRef(data []byte) OrganizationTaskFileRef {
	digest := sha256.Sum256(data)
	return OrganizationTaskFileRef{Bytes: len(data), SHA256: hex.EncodeToString(digest[:])}
}

func (task *Task) organizationTaskFiles(db *gorm.DB) *gorm.DB {
	return db.Model(&OrganizationTaskFile{}).Where("organization_id = ? AND task_row_id = ?", task.OrganizationID, task.ID)
}

func (task *Task) OrganizationFileRefs() []OrganizationTaskFileRef {
	refs := task.PrivateData.OrganizationFiles
	if !task.organizationTaskSuccess() || len(task.PrivateData.OrganizationResult) != 0 || len(refs) > OrganizationTaskFileMaxCount {
		return nil
	}
	var total int
	for _, ref := range refs {
		if ref.Bytes <= 0 || ref.Bytes > OrganizationTaskFileMaxBytes || len(ref.SHA256) != 2*sha256.Size {
			return nil
		}
		total += ref.Bytes
	}
	if total > OrganizationTaskFilesMaxBytes {
		return nil
	}
	return refs
}

// ReadOrganizationTaskFile loads only the selected binary. The caller uses a
// task from an authorized organization read and rechecks it before delivery.
func ReadOrganizationTaskFile(ctx context.Context, task *Task, position int) ([]byte, error) {
	return task.loadOrganizationTaskFile(DB.WithContext(ctx), position)
}

func (task *Task) loadOrganizationTaskFile(db *gorm.DB, position int) ([]byte, error) {
	refs := task.OrganizationFileRefs()
	if position < 1 || position > len(refs) {
		return nil, ErrOrganizationNotFound
	}
	ref := refs[position-1]
	var file OrganizationTaskFile
	err := task.organizationTaskFiles(db).Select("data").Where("position = ? AND LENGTH(data) = ?", position, ref.Bytes).Take(&file).Error
	if errors.Is(err, gorm.ErrRecordNotFound) || err == nil && organizationTaskFileRef(file.Data) != ref {
		return nil, ErrOrganizationNotFound
	}
	return file.Data, err
}
