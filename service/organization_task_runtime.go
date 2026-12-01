package service

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
)

// OrganizationTaskRuntime connects an explicitly provisioned local adapter to
// one organization and one submitting identity. Drain mode keeps the original
// policy's worker available after submissions are stopped.
type OrganizationTaskRuntime struct {
	policy            OrganizationTaskPolicy
	policyHash        string
	acceptSubmissions bool
}

var _ ScheduledSystemTaskHandler = (*OrganizationTaskRuntime)(nil)

type organizationTaskRuntimeConfig struct {
	OrganizationID     int64  `json:"organization_id"`
	ActorUserID        int    `json:"actor_user_id"`
	Endpoint           string `json:"endpoint"`
	Namespace          string `json:"namespace"`
	Model              string `json:"model"`
	MaxUnits           int64  `json:"max_units"`
	QuotaPerUnit       int64  `json:"quota_per_unit"`
	TimeoutSeconds     int64  `json:"timeout_seconds"`
	ArtifactSets       bool   `json:"artifact_sets"`
	ReceiptLookup      bool   `json:"receipt_lookup"`
	RejectionPublicKey string `json:"rejection_public_key"`
}

// NewOrganizationTaskRuntime binds the application to an authenticated local
// task adapter. The loopback bridge is provisioned separately from New API.
// Masters sharing a policy must agree on its durable namespace and receipt
// lookup capability because they claim the same scheduler task type.
func NewOrganizationTaskRuntime(mode, configJSON, token string) (*OrganizationTaskRuntime, error) {
	if mode == "" || mode == "off" {
		return nil, nil
	}
	invalid := errors.New("invalid organization task runtime configuration")
	if mode != "drain" && mode != "submit" || len(configJSON) > 8192 ||
		len(token) < 32 || len(token) > 512 ||
		strings.ContainsFunc(token, func(r rune) bool { return r < '!' || r > '~' }) {
		return nil, invalid
	}
	var cfg organizationTaskRuntimeConfig
	if common.ValidateStrictJSONObject([]byte(configJSON)) != nil || common.UnmarshalJsonStr(configJSON, &cfg) != nil ||
		cfg.TimeoutSeconds < 1 || cfg.TimeoutSeconds > 30 || len(cfg.Model) > 128 ||
		len(cfg.Namespace) == 0 || len(cfg.Namespace) > 128 ||
		strings.ContainsFunc(cfg.Namespace, func(r rune) bool { return r < '!' || r > '~' }) {
		return nil, invalid
	}
	endpoint, err := url.Parse(cfg.Endpoint)
	if err != nil || endpoint.Scheme != "http" || endpoint.Hostname() != "127.0.0.1" ||
		endpoint.User != nil || endpoint.Path != "" || endpoint.RawQuery != "" || endpoint.ForceQuery ||
		strings.Contains(cfg.Endpoint, "#") {
		return nil, invalid
	}
	port, err := strconv.Atoi(endpoint.Port())
	if err != nil || port < 1 || port > 65535 || endpoint.Host != "127.0.0.1:"+strconv.Itoa(port) {
		return nil, invalid
	}

	// Disable environment proxies and redirect following. Neither request
	// data nor the adapter response can change the destination.
	client := &http.Client{
		Transport: &http.Transport{IdleConnTimeout: 30 * time.Second},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	send := func(ctx context.Context, path string, input, result any, allowedFields ...string) error {
		body, err := common.Marshal(struct {
			Namespace string `json:"namespace"`
			Input     any    `json:"input"`
		}{cfg.Namespace, input})
		if err != nil {
			return ErrOrganizationChargeUnconfirmed
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.Endpoint+path, bytes.NewReader(body))
		if err != nil {
			return ErrOrganizationChargeUnconfirmed
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := client.Do(req)
		if err != nil {
			return ErrOrganizationChargeUnconfirmed
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return ErrOrganizationChargeUnconfirmed
		}
		// File bytes use base64 on the wire. Reserve room for each file's
		// padding and the bounded JSON envelope.
		const maxResponse = (model.OrganizationTaskFilesMaxBytes+3*model.OrganizationTaskFileMaxCount+3)*4/3 + 4096
		raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
		if err != nil || len(raw) > maxResponse {
			return ErrOrganizationChargeUnconfirmed
		}
		envelope, err := common.DecodeRawJSONObject(raw)
		var namespace string
		if err != nil || len(envelope) != 2 || common.Unmarshal(envelope["namespace"], &namespace) != nil ||
			namespace != cfg.Namespace || decodeOrganizationTaskAdapterResult(envelope["result"], result, allowedFields) != nil {
			return ErrOrganizationChargeUnconfirmed
		}
		return nil
	}
	adapter := sha256.Sum256([]byte(cfg.Endpoint + "\n" + cfg.Namespace))
	policy := OrganizationTaskPolicy{
		OrganizationID: cfg.OrganizationID,
		ActorUserID:    cfg.ActorUserID,
		AdapterID:      "loopback-task/v1:" + hex.EncodeToString(adapter[:]),
		Model:          cfg.Model,
		MaxUnits:       cfg.MaxUnits,
		QuotaPerUnit:   cfg.QuotaPerUnit,
		Timeout:        time.Duration(cfg.TimeoutSeconds) * time.Second,
		ArtifactSets:   cfg.ArtifactSets,
		Submit: func(ctx context.Context, input OrganizationWalletSyncDispatch) (OrganizationTaskAcceptance, error) {
			var result OrganizationTaskAcceptance
			err := send(ctx, "/submit", input, &result, "ChargeID", "UpstreamID")
			return result, err
		},
		Poll: func(ctx context.Context, input OrganizationTaskQuery) (OrganizationTaskOutcome, error) {
			var result OrganizationTaskOutcome
			err := send(ctx, "/poll", input, &result, "ChargeID", "UpstreamID", "Terminal", "NoCharge", "Units", "Artifact", "Artifacts")
			return result, err
		},
	}
	// Read-side authority for this existing namespace, including its older unbound
	// dispatches. It does not change the payer, price, or scheduler identity.
	if cfg.RejectionPublicKey != "" {
		key, err := hex.DecodeString(cfg.RejectionPublicKey)
		if !cfg.ReceiptLookup || err != nil || len(key) != ed25519.PublicKeySize || hex.EncodeToString(key) != cfg.RejectionPublicKey {
			return nil, invalid
		}
		policy.RejectionNamespace = cfg.Namespace
		policy.RejectionPublicKey = ed25519.PublicKey(key)
	}
	if cfg.ReceiptLookup {
		// Query by original charge in this namespace. The adapter must return
		// the binding recorded at admission, never a value supplied by lookup.
		policy.Lookup = func(ctx context.Context, chargeID int64) (OrganizationTaskLookupResult, error) {
			var result OrganizationTaskLookupResult
			err := send(ctx, "/lookup", struct{ ChargeID int64 }{chargeID}, &result,
				"ChargeID", "BindingHash", "UpstreamID", "Matches")
			return result, err
		}
	}
	hash, err := policy.Digest()
	if err != nil {
		return nil, invalid
	}
	return &OrganizationTaskRuntime{policy: policy, policyHash: hash, acceptSubmissions: mode == "submit"}, nil
}

// A receipt with duplicate or case-aliased fields must not choose a value
// implicitly before settlement. Optional null values retain their wire meaning.
func decodeOrganizationTaskAdapterResult(raw common.RawMessage, result any, allowedFields []string) error {
	fields, err := common.DecodeRawJSONObject(raw)
	if err != nil {
		return err
	}
	if lookup, ok := result.(*OrganizationTaskLookupResult); ok && fields["Outcome"] != nil {
		keys := []string{"Outcome", "ChargeID", "BindingHash", "DecisionID", "DecidedAt", "Final", "Billable", "Signature"}
		if len(fields) != len(keys) {
			return ErrOrganizationChargeUnconfirmed
		}
		for _, k := range keys {
			if fields[k] == nil || bytes.Equal(bytes.TrimSpace(fields[k]), []byte("null")) {
				return ErrOrganizationChargeUnconfirmed
			}
		}
		var proof model.OrganizationTaskRejection
		if err := common.Unmarshal(raw, &proof); err != nil {
			return ErrOrganizationChargeUnconfirmed
		}
		*lookup = OrganizationTaskLookupResult{Rejection: &proof}
		return nil
	}
	for key := range fields {
		if !slices.Contains(allowedFields, key) {
			return ErrOrganizationChargeUnconfirmed
		}
	}
	return common.Unmarshal(raw, result)
}

func (r *OrganizationTaskRuntime) SubmissionPolicy() *OrganizationTaskPolicy {
	if r == nil || !r.acceptSubmissions {
		return nil
	}
	policy := r.policy
	return &policy
}

func (r *OrganizationTaskRuntime) Type() string {
	return model.OrganizationTaskPollType(r.policyHash)
}

func (r *OrganizationTaskRuntime) Interval() time.Duration { return 15 * time.Second }

func (r *OrganizationTaskRuntime) NewPayload() any { return nil }

func (r *OrganizationTaskRuntime) Enabled() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	pending, err := model.HasOrganizationTaskWork(ctx, r.policy.OrganizationID, r.policy.ActorUserID, r.policyHash, r.policy.Lookup != nil)
	if err != nil {
		common.SysError(common.LogText("organization task worker could not check pending work"))
	}
	return pending
}

func (r *OrganizationTaskRuntime) Run(ctx context.Context, task *model.SystemTask, runnerID string) {
	status, reason := model.SystemTaskStatusSucceeded, ""
	if err := PollOrganizationWalletTasks(ctx, r.policy, model.OrganizationTaskLease{TaskID: task.TaskID, RunnerID: runnerID}); err != nil {
		status, reason = model.SystemTaskStatusFailed, "organization_task_poll_incomplete"
	}
	if err := model.FinishSystemTask(task.TaskID, runnerID, status, nil, reason); err != nil && !errors.Is(err, model.ErrSystemTaskLockLost) {
		common.SysError(common.LogText("organization task worker could not record its result"))
	}
}
