package router

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/controller"
	"github.com/QuantumNous/new-api/middleware"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/service"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/mysql"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

type organizationTaskWorkerFixture struct {
	Kind, DSN, Endpoint string
	Org                 int64
	Actor               int
	Session             model.AuthSessionIdentity
	Reservation         *model.OrganizationChargeRequest
	Lease               *model.OrganizationTaskLease
	Claim               bool
	ArtifactSets        bool
}

// The fixture exposes the settlement transaction boundary to the parent
// process. No transaction or database lock is held while waiting for release.
type settlementBarrierPool struct {
	*sql.DB
	ready, resume *os.File
}

func (p settlementBarrierPool) BeginTx(ctx context.Context, opts *sql.TxOptions) (*sql.Tx, error) {
	if _, err := p.ready.Write([]byte{1}); err != nil {
		return nil, err
	}
	var signal [1]byte
	if _, err := io.ReadFull(p.resume, signal[:]); err != nil {
		return nil, err
	}
	return p.DB.BeginTx(ctx, opts)
}

func organizationFixtureTaskLease(t *testing.T, hash string) model.OrganizationTaskLease {
	t.Helper()
	lock := model.SystemTaskLock{Type: model.OrganizationTaskPollType(hash), TaskID: "fixture-pass", LockedBy: "fixture-worker", LockedUntil: time.Now().Add(time.Hour).Unix()}
	require.NoError(t, model.DB.Where("type = ?", lock.Type).FirstOrCreate(&lock).Error)
	return model.OrganizationTaskLease{TaskID: lock.TaskID, RunnerID: lock.LockedBy}
}

func pollOrganizationTaskFixture(t *testing.T, policy service.OrganizationTaskPolicy) error {
	t.Helper()
	hash, err := policy.Digest()
	require.NoError(t, err)
	return service.PollOrganizationWalletTasks(t.Context(), policy, organizationFixtureTaskLease(t, hash))
}

func organizationTaskFixturePolicy(t *testing.T, cfg organizationTaskWorkerFixture) service.OrganizationTaskPolicy {
	t.Helper()
	endpoint, err := url.Parse(cfg.Endpoint)
	require.NoError(t, err)
	require.Equal(t, "http", endpoint.Scheme)
	require.Equal(t, "127.0.0.1", endpoint.Hostname())
	require.NotEmpty(t, endpoint.Port())
	require.Nil(t, endpoint.User)
	require.Empty(t, endpoint.Path)
	require.Empty(t, endpoint.RawQuery)
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	send := func(ctx context.Context, path string, input, output any) error {
		raw, err := common.Marshal(input)
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.Endpoint+path, bytes.NewReader(raw))
		if err != nil {
			return err
		}
		res, err := client.Do(req)
		if err != nil {
			return err
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			return errors.New("synthetic upstream did not confirm request")
		}
		// Include the base64 envelope for a one-byte-over-limit terminal result.
		const maxResponse = (model.OrganizationTaskFilesMaxBytes+3*model.OrganizationTaskFileMaxCount+3)*4/3 + 4096
		raw, err = io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
		if err != nil || len(raw) > maxResponse {
			return errors.New("invalid synthetic upstream response size")
		}
		return common.Unmarshal(raw, output)
	}
	return service.OrganizationTaskPolicy{OrganizationID: cfg.Org, ActorUserID: cfg.Actor, AdapterID: "node-fixture/v1",
		Model: "synthetic-async", MaxUnits: 6, QuotaPerUnit: 10, Timeout: 5 * time.Second, ArtifactSets: cfg.ArtifactSets,
		Submit: func(ctx context.Context, dispatch service.OrganizationWalletSyncDispatch) (service.OrganizationTaskAcceptance, error) {
			var out service.OrganizationTaskAcceptance
			err := send(ctx, "/submit", dispatch, &out)
			return out, err
		},
		Poll: func(ctx context.Context, query service.OrganizationTaskQuery) (service.OrganizationTaskOutcome, error) {
			var out service.OrganizationTaskOutcome
			err := send(ctx, "/poll", query, &out)
			return out, err
		},
	}
}

// The child starts with no application state from the submit server. Its inputs
// (including owned database credentials) travel only over anonymous stdin.
func TestOrganizationWalletTaskPollProcess(t *testing.T) {
	if os.Getenv("NEWAPI_ORGANIZATION_TASK_POLL_CHILD") != "issue8-de-20261128" {
		return
	}
	var cfg organizationTaskWorkerFixture
	require.NoError(t, common.DecodeJson(io.LimitReader(os.Stdin, 16384), &cfg))
	var driver gorm.Dialector
	switch cfg.Kind {
	case "sqlite":
		require.True(t, filepath.IsAbs(cfg.DSN))
		require.Equal(t, "organization.db", filepath.Base(cfg.DSN))
		require.FileExists(t, cfg.DSN)
		driver = sqlite.Open(cfg.DSN + "?_pragma=busy_timeout(5000)")
	case "postgres", "mysql":
		require.Contains(t, cfg.DSN, "/newapi_s2_")
		require.NoError(t, organizationFixtureDSN(cfg.Kind, cfg.DSN, os.Getenv("NEWAPI_S2_"+strings.ToUpper(cfg.Kind)+"_PORT")))
		if cfg.Kind == "postgres" {
			driver = postgres.Open(cfg.DSN)
		} else {
			driver = mysql.Open(cfg.DSN)
		}
	default:
		t.Fatal("unowned database dialect")
	}
	db, err := gorm.Open(driver, &gorm.Config{Logger: gormlogger.Default.LogMode(gormlogger.Silent)})
	require.NoError(t, err)
	pool, err := db.DB()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, pool.Close()) })
	model.DB = db
	common.SetDatabaseTypes(common.DatabaseType(cfg.Kind), common.DatabaseType(cfg.Kind))
	common.RedisEnabled = false
	if cfg.Reservation != nil {
		if cfg.Claim {
			_, granted, err := model.DispatchOrganizationTask(t.Context(), cfg.Session, *cfg.Reservation)
			require.NoError(t, err)
			require.True(t, granted)
			t.Log("DISPATCH_CLAIMED")
			return
		}
		_, err := model.ReserveOrganizationTask(t.Context(), cfg.Session, *cfg.Reservation)
		require.NoError(t, err)
		fmt.Println("RESERVED_BEFORE_EXIT")
		os.Exit(42)
	}
	if cfg.Lease != nil {
		barrier := settlementBarrierPool{pool, os.NewFile(3, "settlement-ready"), os.NewFile(4, "settlement-resume")}
		db.Config.ConnPool, db.Statement.ConnPool = barrier, barrier
		err := service.PollOrganizationWalletTasks(t.Context(), organizationTaskFixturePolicy(t, cfg), *cfg.Lease)
		if errors.Is(err, model.ErrSystemTaskLockLost) {
			t.Log("POLL_RESULT=lease_lost")
			return
		}
		require.NoError(t, err)
		t.Log("POLL_RESULT=settled")
		return
	}
	err = pollOrganizationTaskFixture(t, organizationTaskFixturePolicy(t, cfg))
	if errors.Is(err, service.ErrOrganizationChargeUnconfirmed) {
		t.Log("POLL_RESULT=unconfirmed")
		return
	}
	require.NoError(t, err)
	t.Log("POLL_RESULT=ok")
}

func runOrganizationTaskFixtureProcess(t *testing.T, cfg organizationTaskWorkerFixture) ([]byte, error) {
	t.Helper()
	binary, err := os.Executable()
	require.NoError(t, err)
	input, err := common.Marshal(cfg)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "-test.run", "^TestOrganizationWalletTaskPollProcess$", "-test.v", "-test.timeout=15s")
	cmd.Env = append(os.Environ(), "NEWAPI_ORGANIZATION_TASK_POLL_CHILD=issue8-de-20261128")
	cmd.Stdin = bytes.NewReader(input)
	return cmd.CombinedOutput()
}

func TestOrganizationWalletTask(t *testing.T) {
	f := newOrganizationHTTPFixture(t)
	actor := f.users["member"]
	require.NoError(t, f.db.AutoMigrate(&model.SystemTaskLock{}, &model.OrganizationCharge{}))
	require.NoError(t, f.db.Create(&model.OrganizationWallet{OrganizationID: f.orgA, Balance: 250}).Error)
	require.NoError(t, f.db.Create(&model.OrganizationWallet{OrganizationID: f.orgB, Balance: 80}).Error)
	require.NoError(t, f.db.Model(&model.User{}).Where("id = ?", actor.Id).UpdateColumn("quota", 123).Error)
	oldOrigins := common.SessionCookieTrustedURLs
	common.SessionCookieTrustedURLs = []string{f.server.URL}
	t.Cleanup(func() { common.SessionCookieTrustedURLs = oldOrigins })

	var subjects sync.Map
	var submissions, polls, mode atomic.Int32
	artifact := bytes.Repeat([]byte{0xa5}, model.OrganizationTaskResultMaxBytes)
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	var releaseOnce sync.Once
	reply := func(w http.ResponseWriter, value any) {
		raw, err := common.Marshal(value)
		if err != nil {
			w.WriteHeader(500)
			return
		}
		_, _ = w.Write(raw)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/submit":
			var in service.OrganizationWalletSyncDispatch
			if common.DecodeJson(io.LimitReader(r.Body, 8192), &in) != nil || in.ChargeID <= 0 ||
				in.Model != "synthetic-async" || in.MaxUnits != 6 {
				w.WriteHeader(400)
				return
			}
			submissions.Add(1)
			handle := "upstream-" + strconv.FormatInt(in.ChargeID, 10)
			subjects.Store(handle, in.Text)
			switch in.Text {
			case "success":
				select {
				case entered <- struct{}{}:
				default:
				}
				<-release
			case "ack lost":
				w.WriteHeader(503)
				return
			}
			reply(w, service.OrganizationTaskAcceptance{ChargeID: in.ChargeID, UpstreamID: handle})
		case "/poll":
			var query service.OrganizationTaskQuery
			if common.DecodeJson(io.LimitReader(r.Body, 4096), &query) != nil || query.UpstreamID != "upstream-"+strconv.FormatInt(query.ChargeID, 10) {
				w.WriteHeader(400)
				return
			}
			actual, ok := subjects.Load(query.UpstreamID)
			if !ok || actual == "ack lost" {
				w.WriteHeader(400)
				return
			}
			polls.Add(1)
			if actual == "keep waiting" {
				reply(w, service.OrganizationTaskOutcome{ChargeID: query.ChargeID, UpstreamID: query.UpstreamID})
				return
			}
			units := int64(4)
			out := service.OrganizationTaskOutcome{ChargeID: query.ChargeID, UpstreamID: query.UpstreamID, Terminal: true, Units: &units}
			switch mode.Load() {
			case 1:
				if actual == "success" {
					out.UpstreamID = "wrong-handle"
				} else {
					out.Units = nil
				}
			case 2:
				switch actual {
				case "zero cost":
					out.Units, out.NoCharge = nil, true
				case "success":
					out.Artifact = artifact
				case "oversized":
					out.Artifact = bytes.Repeat([]byte{0xa5}, len(artifact)+1)
				}
			default:
				out.Terminal, out.Units = false, nil
			}
			reply(w, out)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }); upstream.Close() })
	cfg := organizationTaskWorkerFixture{Kind: f.mainKind, DSN: f.mainDSN, Endpoint: upstream.URL, Org: f.orgA, Actor: actor.Id}
	f.engine.POST("/api/organizations/:org_id/wallet/task-fixture", middleware.UserAuth(), controller.OrganizationWalletTaskHandler(organizationTaskFixturePolicy(t, cfg)))
	path := fmt.Sprintf("/api/organizations/%d/wallet/task-fixture", f.orgA)
	key := func(n int) string { return fmt.Sprintf("92000000-0000-4000-8000-%012d", n) }
	headers := http.Header{"Content-Type": {"application/json"}, "Origin": {f.server.URL}}
	submit := func(t *testing.T, n int, text string) (int, map[string]any) {
		t.Helper()
		body, err := common.Marshal(map[string]string{"request_id": key(n), "text": text})
		require.NoError(t, err)
		status, _, data := f.request(t, "POST", path, "member", string(body), headers)
		return status, data
	}
	checkWallet := func(t *testing.T, balance, reserved int64) {
		t.Helper()
		var a, b model.OrganizationWallet
		require.NoError(t, f.db.Where("organization_id = ?", f.orgA).First(&a).Error)
		require.NoError(t, f.db.Where("organization_id = ?", f.orgB).First(&b).Error)
		assert.Equal(t, balance, a.Balance)
		assert.Equal(t, reserved, a.Reserved)
		assert.EqualValues(t, 80, b.Balance)
		assert.Zero(t, b.Reserved)
		var u model.User
		require.NoError(t, f.db.First(&u, actor.Id).Error)
		assert.EqualValues(t, 123, u.Quota)
	}
	restartPoller := func(t *testing.T, want string) {
		t.Helper()
		out, err := runOrganizationTaskFixtureProcess(t, cfg)
		// Avoid including fixture DSNs from nested driver diagnostics in output.
		require.NoError(t, err, "fresh poller failed")
		require.Contains(t, string(out), "POLL_RESULT="+want)
	}
	taskBinding := func(t *testing.T, id string) model.OrganizationTaskReceipt {
		t.Helper()
		rowID, err := strconv.ParseInt(id, 10, 64)
		require.NoError(t, err)
		var task model.Task
		require.NoError(t, f.db.First(&task, rowID).Error)
		require.NotNil(t, task.BillingRef)
		chargeID, err := strconv.ParseInt(strings.TrimPrefix(*task.BillingRef, "organization-charge-"), 10, 64)
		require.NoError(t, err)
		var charge model.OrganizationCharge
		require.NoError(t, f.db.Where("policy_hash = ? AND id = ?", task.BillingProgress, chargeID).First(&charge).Error)
		return model.OrganizationTaskReceipt{Charge: charge, TaskRowID: task.ID, PublicID: task.TaskID,
			UpstreamID: task.PrivateData.UpstreamTaskID, Status: task.Status}
	}
	var successID, zeroID string
	t.Run("atomic reserve and duplicate dispatch", func(t *testing.T) {
		body, err := common.Marshal(map[string]string{"request_id": key(1), "text": "success"})
		require.NoError(t, err)
		req, err := http.NewRequestWithContext(t.Context(), "POST", f.server.URL+path, bytes.NewReader(body))
		require.NoError(t, err)
		req.Header = headers.Clone()
		req.Header.Set("Authorization", "Bearer "+f.bearer["member"])
		type response struct {
			http *http.Response
			err  error
		}
		done := make(chan response, 1)
		go func() { res, err := f.client.Do(req); done <- response{res, err} }()
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("synthetic submit not reached")
		}
		t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })
		checkWallet(t, 250, 60)
		status, replay := submit(t, 1, "success")
		require.Equal(t, 202, status)
		assert.EqualValues(t, 1, submissions.Load())
		status, changed := submit(t, 1, "different")
		assert.Equal(t, 409, status)
		assert.Equal(t, "ORG_IDEMPOTENCY_CONFLICT", changed["code"])
		releaseOnce.Do(func() { close(release) })
		res := <-done
		require.NoError(t, res.err)
		defer res.http.Body.Close()
		require.Equal(t, 202, res.http.StatusCode)
		var result map[string]any
		require.NoError(t, common.DecodeJson(res.http.Body, &result))
		data := result["data"].(map[string]any)
		assert.Equal(t, replay["data"].(map[string]any)["task_row_id"], data["task_row_id"])
		successID = data["task_row_id"].(string)
		assert.Equal(t, string(model.TaskStatusSubmitted), data["status"])
	})
	t.Run("durable acknowledgement and unknown send", func(t *testing.T) {
		status, result := submit(t, 2, "zero cost")
		require.Equal(t, 202, status)
		zeroID = result["data"].(map[string]any)["task_row_id"].(string)
		status, result = submit(t, 3, "ack lost")
		assert.Equal(t, 502, status)
		assert.Equal(t, "ORG_WALLET_OUTCOME_UNCONFIRMED", result["code"])
		status, _ = submit(t, 3, "ack lost")
		assert.Equal(t, 202, status)
		assert.EqualValues(t, 3, submissions.Load())
		checkWallet(t, 250, 180)
	})
	t.Run("restart preserves unconfirmed charges and transaction rollback", func(t *testing.T) {
		mode.Store(1)
		restartPoller(t, "unconfirmed")
		assert.EqualValues(t, 2, polls.Load())
		checkWallet(t, 250, 180)

		binding := taskBinding(t, successID)
		failure := errors.New("synthetic terminal write failure")
		require.NoError(t, f.db.Callback().Update().Before("gorm:update").Register("fixture:abort-task-terminal", func(tx *gorm.DB) {
			if tx.Statement.Table == "tasks" {
				_ = tx.AddError(failure)
			}
		}))
		err := organizationFixtureTaskLease(t, binding.Charge.PolicyHash).FinishOrganizationTask(t.Context(), binding, 40, false, artifact)
		require.NoError(t, f.db.Callback().Update().Remove("fixture:abort-task-terminal"))
		require.ErrorIs(t, err, failure)
		checkWallet(t, 250, 180)
		after := taskBinding(t, successID)
		assert.Equal(t, binding, after)
		assert.Equal(t, model.TaskStatus(model.TaskStatusSubmitted), after.Status)
		var unchanged model.Task
		require.NoError(t, f.db.First(&unchanged, binding.TaskRowID).Error)
		assert.Empty(t, unchanged.PrivateData.OrganizationResult)

		_, err = model.FinishOrganizationCharge(t.Context(), binding.Charge, 40, false)
		require.ErrorIs(t, err, model.ErrOrganizationConflict, "sync settlement cannot split a task transaction")
	})
	t.Run("revoked member, original wallet, and organization reads", func(t *testing.T) {
		identity := service.AuthIdentity{UserID: actor.Id, SessionID: f.sids["member"], UserAuthVersion: 1, SessionVersion: 1}
		req := model.OrganizationChargeRequest{OrganizationID: f.orgA, RequestKey: key(4), QuotaPerUnit: 10, Reserve: 60,
			PolicyHash: strings.Repeat("1", 64), RequestHash: strings.Repeat("2", 64)}
		unsent, err := model.ReserveOrganizationTask(t.Context(), identity, req)
		require.NoError(t, err)
		checkWallet(t, 250, 240)
		require.NoError(t, f.db.Model(&model.OrganizationMember{}).Where("organization_id = ? AND user_id = ?", f.orgA, actor.Id).
			UpdateColumn("removed_at", 1).Error)
		_, granted, err := model.DispatchOrganizationTask(t.Context(), identity, req)
		assert.False(t, granted)
		require.ErrorIs(t, err, model.ErrOrganizationNotFound)
		for range 2 {
			require.NoError(t, model.CancelUnsentOrganizationTask(t.Context(), unsent))
		}
		checkWallet(t, 250, 180)
		mode.Store(2)
		restartPoller(t, "ok")
		restartPoller(t, "ok")
		checkWallet(t, 210, 60)
		assert.EqualValues(t, 3, submissions.Load())
		assert.EqualValues(t, 4, polls.Load())

		settled := taskBinding(t, successID)
		refunded := taskBinding(t, zeroID)
		require.NoError(t, organizationFixtureTaskLease(t, settled.Charge.PolicyHash).FinishOrganizationTask(t.Context(), settled, 40, false, artifact))
		require.NoError(t, organizationFixtureTaskLease(t, refunded.Charge.PolicyHash).FinishOrganizationTask(t.Context(), refunded, 0, true, nil))
		require.ErrorIs(t, organizationFixtureTaskLease(t, settled.Charge.PolicyHash).FinishOrganizationTask(t.Context(), settled, 50, false, artifact), model.ErrOrganizationConflict)
		require.ErrorIs(t, organizationFixtureTaskLease(t, settled.Charge.PolicyHash).FinishOrganizationTask(t.Context(), settled, 40, false, []byte("replacement")), model.ErrOrganizationConflict)
		require.ErrorIs(t, organizationFixtureTaskLease(t, settled.Charge.PolicyHash).FinishOrganizationTask(t.Context(), settled, 0, true, nil), model.ErrOrganizationConflict)
		assert.Equal(t, settled, taskBinding(t, successID))
		assert.Equal(t, refunded, taskBinding(t, zeroID))
		checkWallet(t, 210, 60)

		detail := func(t *testing.T, id, by string, org int64) (int, map[string]any) {
			t.Helper()
			status, _, body := f.request(t, "GET", fmt.Sprintf("/api/organizations/%d/tasks/%s", org, id), by, "", headers)
			return status, body
		}
		for _, tc := range []struct{ id, expected string }{{successID, string(model.TaskStatusSuccess)}, {zeroID, string(model.TaskStatusFailure)}} {
			status, result := detail(t, tc.id, "owner", f.orgA)
			require.Equal(t, 200, status)
			assert.Equal(t, tc.expected, result["data"].(map[string]any)["status"])
			status, _ = detail(t, tc.id, "member", f.orgA)
			assert.Equal(t, 404, status)
			status, _ = detail(t, tc.id, "foreign", f.orgB)
			assert.Equal(t, 404, status)
		}
		status, _, list := f.request(t, "GET", fmt.Sprintf("/api/task/self?org_id=%d", f.orgA), "owner", "", headers)
		require.Equal(t, 200, status)
		combined, err := common.Marshal(list)
		require.NoError(t, err)
		assert.Contains(t, string(combined), string(model.TaskStatusSuccess))
		assert.Contains(t, string(combined), string(model.TaskStatusFailure))
		status, _, list = f.request(t, "GET", "/api/task/self", "member", "", headers)
		require.Equal(t, 200, status)
		combined, err = common.Marshal(list)
		require.NoError(t, err)
		assert.NotContains(t, string(combined), "organization-task")
	})
	t.Run("settled artifact uses private organization download", func(t *testing.T) {
		base := fmt.Sprintf("/api/organizations/%d/tasks/%s/artifacts", f.orgA, successID)
		code, responseHeaders, result := f.request(t, "GET", base, "owner", "", nil)
		require.Equal(t, 200, code)
		assert.True(t, organizationPrivateNoStore(responseHeaders.Values("Cache-Control")))
		list := result["data"].(map[string]any)["artifacts"].([]any)
		require.Len(t, list, 1)
		content := base + "/result/content"
		assert.Equal(t, map[string]any{"key": "result", "type": "file", "mime_type": "application/octet-stream", "content_url": content}, list[0])
		download := func(method, endpoint, viewer string, headers http.Header) (int, http.Header, []byte) {
			req, err := http.NewRequestWithContext(t.Context(), method, f.server.URL+endpoint, nil)
			require.NoError(t, err)
			for name, values := range headers {
				req.Header[name] = values
			}
			if viewer != "" {
				req.Header.Set("Authorization", "Bearer "+f.bearer[viewer])
			}
			resp, err := f.client.Do(req)
			require.NoError(t, err)
			defer resp.Body.Close()
			raw, err := io.ReadAll(io.LimitReader(resp.Body, int64(len(artifact)+1)))
			require.NoError(t, err)
			return resp.StatusCode, resp.Header, raw
		}
		code, responseHeaders, raw := download("GET", content, "owner", nil)
		require.Equal(t, 200, code)
		assert.Equal(t, artifact, raw)
		assert.Equal(t, `attachment; filename="task-result.bin"`, responseHeaders.Get("Content-Disposition"))
		assert.Equal(t, "nosniff", responseHeaders.Get("X-Content-Type-Options"))
		etag := responseHeaders.Get("ETag")
		require.NotEmpty(t, etag)
		for _, tc := range []struct {
			method, path, viewer string
			headers              http.Header
			want                 int
			size                 int
		}{
			{"HEAD", content, "owner", nil, 200, 0},
			{"GET", content, "owner", http.Header{"Range": {"bytes=1-3"}}, 206, 3},
			{"GET", content, "owner", http.Header{"If-None-Match": {etag}}, 304, 0},
			{"GET", content, "owner", http.Header{"Range": {"bytes=70000-"}}, 416, -1},
			{"HEAD", content, "member", http.Header{"If-None-Match": {etag}}, 404, 0},
			{"GET", strings.Replace(content, fmt.Sprintf("/%d/", f.orgA), fmt.Sprintf("/%d/", f.orgB), 1), "foreign", nil, 404, -1},
			{"GET", content, "", nil, 401, -1},
			{"GET", base + "/different/content", "owner", nil, 404, -1},
		} {
			code, responseHeaders, raw := download(tc.method, tc.path, tc.viewer, tc.headers)
			assert.Equal(t, tc.want, code, "%s %s %s", tc.method, tc.path, tc.viewer)
			assert.True(t, organizationPrivateNoStore(responseHeaders.Values("Cache-Control")))
			if tc.size >= 0 {
				assert.Len(t, raw, tc.size)
			}
			if tc.want >= 400 {
				assert.Empty(t, responseHeaders.Get("Content-Disposition"))
			}
		}
		code, _, _ = f.request(t, "GET", fmt.Sprintf("/api/organizations/%d/tasks/%s/artifacts", f.orgA, zeroID), "owner", "", nil)
		assert.Equal(t, 404, code)
		t.Run("revoked before conditional response", func(t *testing.T) {
			member := f.db.Model(&model.OrganizationMember{}).Where("organization_id = ? AND user_id = ?", f.orgA, actor.Id)
			require.NoError(t, member.UpdateColumn("removed_at", 0).Error)
			pool := &organizationTaskBatchPublicationPool{ConnPool: f.db.ConnPool, entered: make(chan struct{}), release: make(chan struct{})}
			originalPool, originalStatementPool := f.db.ConnPool, f.db.Statement.ConnPool
			f.db.ConnPool, f.db.Statement.ConnPool = pool, pool
			const callback = "test:organization-wallet-task-artifact-publication"
			var release sync.Once
			defer func() {
				release.Do(func() { close(pool.release) })
				f.db.ConnPool, f.db.Statement.ConnPool = originalPool, originalStatementPool
				require.NoError(t, f.db.Callback().Query().Remove(callback))
			}()
			require.NoError(t, f.db.Callback().Query().After("gorm:query").Register(callback, func(tx *gorm.DB) {
				if transaction, ok := tx.Statement.ConnPool.(*organizationTaskBatchPublicationTx); ok && tx.Statement.Table == "tasks" && tx.Error == nil {
					transaction.taskRead = true
				}
			}))
			req, err := http.NewRequestWithContext(t.Context(), "GET", f.server.URL+content, nil)
			require.NoError(t, err)
			req.Header.Set("Authorization", "Bearer "+f.bearer["member"])
			req.Header.Set("If-None-Match", etag)
			type result struct {
				status  int
				headers http.Header
				body    []byte
				err     error
			}
			done := make(chan result, 1)
			go func() {
				resp, err := f.client.Do(req)
				if err != nil {
					done <- result{err: err}
					return
				}
				defer resp.Body.Close()
				raw, err := io.ReadAll(io.LimitReader(resp.Body, int64(len(artifact)+1)))
				done <- result{resp.StatusCode, resp.Header, raw, err}
			}()
			select {
			case <-pool.entered:
			case <-time.After(5 * time.Second):
				t.Fatal("first organization read did not finish")
			}
			require.NoError(t, member.UpdateColumn("removed_at", 1).Error)
			release.Do(func() { close(pool.release) })
			res := <-done
			require.NoError(t, res.err)
			assert.Equal(t, 404, res.status)
			assert.Empty(t, res.headers.Get("ETag"))
			assert.Empty(t, res.headers.Get("Content-Disposition"))
			assert.True(t, organizationPrivateNoStore(res.headers.Values("Cache-Control")))
			assert.NotEqual(t, artifact, res.body)
		})
	})
	t.Run("unconfirmed early tasks do not starve following pages", func(t *testing.T) {
		require.NoError(t, f.db.Model(&model.OrganizationMember{}).Where("organization_id = ? AND user_id = ?", f.orgA, actor.Id).
			UpdateColumn("removed_at", 0).Error)
		require.NoError(t, f.db.Model(&model.OrganizationWallet{}).Where("organization_id = ?", f.orgA).UpdateColumn("balance", 2000).Error)
		for index := range 20 {
			status, _ := submit(t, 100+index, "keep waiting")
			require.Equal(t, 202, status)
		}
		status, receipt := submit(t, 120, "later")
		require.Equal(t, 202, status)
		id := receipt["data"].(map[string]any)["task_row_id"].(string)
		before := polls.Load()
		restartPoller(t, "ok")
		assert.EqualValues(t, 21, polls.Load()-before)
		status, _, detail := f.request(t, "GET", fmt.Sprintf("/api/organizations/%d/tasks/%s", f.orgA, id), "owner", "", headers)
		require.Equal(t, 200, status)
		assert.Equal(t, string(model.TaskStatusSuccess), detail["data"].(map[string]any)["status"])
		checkWallet(t, 1960, 1260)
	})
	t.Run("restart reclaims expired unsent intent only", func(t *testing.T) {
		identity := service.AuthIdentity{UserID: actor.Id, SessionID: f.sids["member"], UserAuthVersion: 1, SessionVersion: 1}
		req := model.OrganizationChargeRequest{OrganizationID: f.orgA, RequestKey: key(200), QuotaPerUnit: 10, Reserve: 60,
			PolicyHash: taskBinding(t, successID).Charge.PolicyHash, RequestHash: strings.Repeat("a", 64)}
		crash := cfg
		crash.Session, crash.Reservation = identity, &req
		raw, err := runOrganizationTaskFixtureProcess(t, crash)
		var quit *exec.ExitError
		require.ErrorAs(t, err, &quit)
		require.Equal(t, 42, quit.ExitCode())
		require.Contains(t, string(raw), "RESERVED_BEFORE_EXIT")
		expired, err := model.ReserveOrganizationTask(t.Context(), identity, req)
		require.NoError(t, err)
		freshReq, claimedReq := req, req
		freshReq.RequestKey, claimedReq.RequestKey = key(201), key(202)
		fresh, err := model.ReserveOrganizationTask(t.Context(), identity, freshReq)
		require.NoError(t, err)
		_, err = model.ReserveOrganizationTask(t.Context(), identity, claimedReq)
		require.NoError(t, err)
		claimed, granted, err := model.DispatchOrganizationTask(t.Context(), identity, claimedReq)
		require.NoError(t, err)
		require.True(t, granted)
		oldTime := time.Now().Add(-3 * time.Minute).Unix()
		require.NoError(t, f.db.Model(&model.Task{}).Where("id IN ?", []int64{expired.TaskRowID, claimed.TaskRowID}).
			UpdateColumn("submit_time", oldTime).Error)
		require.NoError(t, f.db.Model(&model.OrganizationCharge{}).Where("id IN ?", []int64{expired.Charge.ID, claimed.Charge.ID}).
			UpdateColumn("created_at", oldTime).Error)
		before := submissions.Load()
		checkWallet(t, 1960, 1440)
		restartPoller(t, "ok")
		restartPoller(t, "ok")
		checkWallet(t, 1960, 1380)
		assert.Equal(t, before, submissions.Load())
		tasks := []struct {
			task   model.OrganizationTaskReceipt
			charge string
			status model.TaskStatus
		}{
			{expired, model.OrganizationChargeReleased, model.TaskStatusFailure},
			{fresh, model.OrganizationChargeReserved, model.TaskStatusUnknown},
			{claimed, model.OrganizationChargeDispatched, model.TaskStatusUnknown},
		}
		for _, expected := range tasks {
			actual := taskBinding(t, strconv.FormatInt(expected.task.TaskRowID, 10))
			assert.Equal(t, expected.charge, actual.Charge.State)
			assert.Equal(t, expected.status, actual.Status)
			assert.Empty(t, actual.UpstreamID)
		}
		_, granted, err = model.DispatchOrganizationTask(t.Context(), identity, req)
		require.NoError(t, err)
		assert.False(t, granted, "a stale sender cannot reclaim a cancelled intent")
	})
	t.Run("oversized terminal output stays unresolved", func(t *testing.T) {
		code, receipt := submit(t, 203, "oversized")
		require.Equal(t, 202, code)
		id := receipt["data"].(map[string]any)["task_row_id"].(string)
		restartPoller(t, "unconfirmed")
		checkWallet(t, 1960, 1440)
		assert.Equal(t, model.OrganizationChargeDispatched, taskBinding(t, id).Charge.State)
		code, _, _ = f.request(t, "GET", fmt.Sprintf("/api/organizations/%d/tasks/%s/artifacts", f.orgA, id), "owner", "", nil)
		assert.Equal(t, 404, code)
	})
}

func TestOrganizationTaskCleanupDispatchRace(t *testing.T) {
	f := newOrganizationHTTPFixture(t)
	actor := f.users["member"]
	require.NoError(t, f.db.AutoMigrate(&model.SystemTaskLock{}, &model.OrganizationCharge{}))
	require.NoError(t, f.db.Create(&model.OrganizationWallet{OrganizationID: f.orgA, Balance: 250}).Error)
	identity := service.AuthIdentity{UserID: actor.Id, SessionID: f.sids["member"], UserAuthVersion: 1, SessionVersion: 1}
	req := model.OrganizationChargeRequest{OrganizationID: f.orgA, RequestKey: "92000000-0000-4000-8000-000000000204",
		QuotaPerUnit: 10, Reserve: 60, PolicyHash: strings.Repeat("a", 64), RequestHash: strings.Repeat("b", 64)}
	task, err := model.ReserveOrganizationTask(t.Context(), identity, req)
	require.NoError(t, err)
	oldTime := time.Now().Add(-3 * time.Minute).Unix()
	require.NoError(t, f.db.Model(&model.Task{}).Where("id = ?", task.TaskRowID).UpdateColumn("submit_time", oldTime).Error)
	require.NoError(t, f.db.Model(&model.OrganizationCharge{}).Where("id = ?", task.Charge.ID).UpdateColumn("created_at", oldTime).Error)
	selected, continueCleanup := make(chan struct{}), make(chan struct{})
	var resume sync.Once
	var reached atomic.Bool
	const callback = "test:organization-wallet-expired-candidate"
	require.NoError(t, f.db.Callback().Query().After("gorm:query").Register(callback, func(tx *gorm.DB) {
		rows, ok := tx.Statement.Dest.(*[]model.Task)
		if !ok {
			return
		}
		for _, row := range *rows {
			if row.ID == task.TaskRowID && row.BillingState == model.TaskBillingIntent && reached.CompareAndSwap(false, true) {
				close(selected)
				<-continueCleanup
			}
		}
	}))
	defer func() {
		resume.Do(func() { close(continueCleanup) })
		require.NoError(t, f.db.Callback().Query().Remove(callback))
	}()
	result := make(chan error, 1)
	go func() {
		result <- organizationFixtureTaskLease(t, req.PolicyHash).ReconcileUnsentOrganizationTasks(t.Context(), f.orgA, actor.Id, req.PolicyHash)
	}()
	select {
	case <-selected:
	case <-time.After(5 * time.Second):
		t.Fatal("expired intent was not selected by the cleanup worker")
	}
	claim := organizationTaskWorkerFixture{Kind: f.mainKind, DSN: f.mainDSN, Session: identity, Reservation: &req, Claim: true}
	raw, err := runOrganizationTaskFixtureProcess(t, claim)
	require.NoError(t, err, "a separate connection could not claim the reservation")
	require.Contains(t, string(raw), "DISPATCH_CLAIMED")
	resume.Do(func() { close(continueCleanup) })
	require.NoError(t, <-result)
	var wallet model.OrganizationWallet
	require.NoError(t, f.db.Where("organization_id = ?", f.orgA).First(&wallet).Error)
	assert.EqualValues(t, 250, wallet.Balance)
	assert.EqualValues(t, 60, wallet.Reserved)
	current, err := model.ReserveOrganizationTask(t.Context(), identity, req)
	require.NoError(t, err)
	assert.Equal(t, model.OrganizationChargeDispatched, current.Charge.State)
	assert.NotZero(t, current.Charge.DispatchedAt)
	assert.Empty(t, current.UpstreamID)
}

func TestOrganizationWalletTaskFileSet(t *testing.T) {
	f := newOrganizationHTTPFixture(t)
	require.NoError(t, f.db.AutoMigrate(&model.SystemTaskLock{}, &model.OrganizationCharge{}, &model.OrganizationTaskFile{}))
	require.NoError(t, f.db.Create(&model.OrganizationWallet{OrganizationID: f.orgA, Balance: 500}).Error)
	oldOrigins := common.SessionCookieTrustedURLs
	common.SessionCookieTrustedURLs = []string{f.server.URL}
	t.Cleanup(func() { common.SessionCookieTrustedURLs = oldOrigins })

	files := [][]byte{
		bytes.Repeat([]byte{0x61}, model.OrganizationTaskFileMaxBytes),
		bytes.Repeat([]byte{0x62}, model.OrganizationTaskFileMaxBytes),
	}
	var mode, polls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var result any
		switch r.URL.Path {
		case "/submit":
			var in service.OrganizationWalletSyncDispatch
			if common.DecodeJson(io.LimitReader(r.Body, 4096), &in) != nil || in.ChargeID <= 0 {
				w.WriteHeader(400)
				return
			}
			result = service.OrganizationTaskAcceptance{ChargeID: in.ChargeID, UpstreamID: strconv.FormatInt(in.ChargeID, 10)}
		case "/poll":
			var query service.OrganizationTaskQuery
			if common.DecodeJson(io.LimitReader(r.Body, 4096), &query) != nil || query.UpstreamID != strconv.FormatInt(query.ChargeID, 10) {
				w.WriteHeader(400)
				return
			}
			polls.Add(1)
			units := int64(4)
			out := service.OrganizationTaskOutcome{ChargeID: query.ChargeID, UpstreamID: query.UpstreamID,
				Terminal: true, Units: &units, Artifacts: files}
			variant := mode.Load()
			switch variant {
			case 1:
				out.Artifacts = [][]byte{make([]byte, len(files[0])+1)}
			case 2:
				out.Artifacts = [][]byte{files[0], files[1], {1}}
			case 3:
				out.Artifacts = [][]byte{{1}, {2}, {3}, {4}, {5}}
			case 4:
				out.Artifact = []byte("inline")
			}
			response := any(out)
			if variant == 5 {
				// Advertise a present but empty set, which omitempty would drop.
				response = struct {
					service.OrganizationTaskOutcome
					Artifacts [][]byte
				}{out, [][]byte{}}
			}
			raw, err := common.Marshal(response)
			if err != nil {
				w.WriteHeader(500)
				return
			}
			_, _ = w.Write(raw)
			return
		default:
			w.WriteHeader(404)
			return
		}
		raw, err := common.Marshal(result)
		if err != nil {
			w.WriteHeader(500)
			return
		}
		_, _ = w.Write(raw)
	}))
	t.Cleanup(upstream.Close)
	cfg := organizationTaskWorkerFixture{Kind: f.mainKind, DSN: f.mainDSN, Endpoint: upstream.URL, Org: f.orgA,
		Actor: f.users["member"].Id, ArtifactSets: true}
	policy := organizationTaskFixturePolicy(t, cfg)
	f.engine.POST("/api/organizations/:org_id/wallet/files-fixture", middleware.UserAuth(), controller.OrganizationWalletTaskHandler(policy))
	submit := func(t *testing.T, suffix string) (string, model.OrganizationTaskReceipt) {
		t.Helper()
		endpoint := fmt.Sprintf("/api/organizations/%d/wallet/files-fixture", f.orgA)
		raw, err := common.Marshal(map[string]string{"request_id": "71000000-0000-4000-8000-" + suffix, "text": "private task fixture"})
		require.NoError(t, err)
		code, _, payload := f.request(t, "POST", endpoint, "member", string(raw), http.Header{"Content-Type": {"application/json"}, "Origin": {f.server.URL}})
		require.Equal(t, 202, code)
		id := payload["data"].(map[string]any)["task_row_id"].(string)
		var task model.Task
		require.NoError(t, f.db.First(&task, id).Error)
		var charge model.OrganizationCharge
		chargeID, err := strconv.ParseInt(task.PrivateData.UpstreamTaskID, 10, 64)
		require.NoError(t, err)
		require.NoError(t, f.db.First(&charge, chargeID).Error)
		return fmt.Sprintf("/api/organizations/%d/tasks/%s/artifacts", f.orgA, id), model.OrganizationTaskReceipt{
			Charge: charge, TaskRowID: task.ID, PublicID: task.TaskID, UpstreamID: task.PrivateData.UpstreamTaskID}
	}
	check := func(t *testing.T, binding model.OrganizationTaskReceipt, expectedState string, balance, reserved, fileCount int64) {
		t.Helper()
		var charge model.OrganizationCharge
		var wallet model.OrganizationWallet
		var n int64
		require.NoError(t, f.db.First(&charge, binding.Charge.ID).Error)
		require.NoError(t, f.db.First(&wallet, binding.Charge.WalletID).Error)
		require.NoError(t, f.db.Model(&model.OrganizationTaskFile{}).Where("task_row_id = ?", binding.TaskRowID).Count(&n).Error)
		assert.Equal(t, expectedState, charge.State)
		assert.Equal(t, balance, wallet.Balance)
		assert.Equal(t, reserved, wallet.Reserved)
		assert.Equal(t, fileCount, n)
	}
	base, task := submit(t, "000000000001")
	first, second := base+"/result-1/content", base+"/result-2/content"
	legacyPolicy := policy
	legacyPolicy.ArtifactSets = false
	require.NoError(t, pollOrganizationTaskFixture(t, legacyPolicy))
	assert.Zero(t, polls.Load(), "old policy must not claim the new result contract")
	status, _, _ := f.request(t, "GET", base, "member", "", nil)
	assert.Equal(t, 404, status)

	t.Run("second file write rolls back all state", func(t *testing.T) {
		const callback = "test:second-organization-file-failure"
		failed := errors.New("synthetic second file write failure")
		require.NoError(t, f.db.Callback().Create().Before("gorm:create").Register(callback, func(tx *gorm.DB) {
			if row, ok := tx.Statement.Dest.(*model.OrganizationTaskFile); ok && row.Position == 2 {
				_ = tx.AddError(failed)
			}
		}))
		err := pollOrganizationTaskFixture(t, policy)
		require.NoError(t, f.db.Callback().Create().Remove(callback))
		require.ErrorIs(t, err, failed)
		check(t, task, model.OrganizationChargeDispatched, 500, 60, 0)
		var pending model.Task
		require.NoError(t, f.db.First(&pending, task.TaskRowID).Error)
		assert.Equal(t, model.TaskBillingReady, pending.BillingState)
		assert.Empty(t, pending.PrivateData.OrganizationFiles)
	})

	t.Run("restarted worker delivers two full files", func(t *testing.T) {
		raw, err := runOrganizationTaskFixtureProcess(t, cfg)
		require.NoError(t, err, "fresh worker failed")
		require.Contains(t, string(raw), "POLL_RESULT=ok")
		check(t, task, model.OrganizationChargeSettled, 460, 0, 2)
		require.NoError(t, organizationFixtureTaskLease(t, task.Charge.PolicyHash).FinishOrganizationTaskFiles(t.Context(), task, 40, files))
		require.ErrorIs(t, organizationFixtureTaskLease(t, task.Charge.PolicyHash).FinishOrganizationTaskFiles(t.Context(), task, 40, [][]byte{files[1], files[0]}), model.ErrOrganizationConflict)
		require.ErrorIs(t, organizationFixtureTaskLease(t, task.Charge.PolicyHash).FinishOrganizationTask(t.Context(), task, 40, false, []byte("different representation")), model.ErrOrganizationConflict)
		check(t, task, model.OrganizationChargeSettled, 460, 0, 2)
		status, _, payload := f.request(t, "GET", base, "member", "", nil)
		require.Equal(t, 200, status)
		items := payload["data"].(map[string]any)["artifacts"].([]any)
		require.Len(t, items, 2)
		assert.Equal(t, first, items[0].(map[string]any)["content_url"])
		assert.Equal(t, second, items[1].(map[string]any)["content_url"])
	})

	download := func(t *testing.T, method, path, actor string, headers http.Header) (int, http.Header, []byte) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, f.server.URL+path, nil)
		require.NoError(t, err)
		for name, values := range headers {
			req.Header[name] = values
		}
		if actor != "" {
			req.Header.Set("Authorization", "Bearer "+f.bearer[actor])
		}
		resp, err := f.client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		raw, err := io.ReadAll(io.LimitReader(resp.Body, model.OrganizationTaskFileMaxBytes+1))
		require.NoError(t, err)
		return resp.StatusCode, resp.Header, raw
	}
	t.Run("private delivery and storage integrity", func(t *testing.T) {
		status, _, body := download(t, "GET", first, "member", nil)
		require.Equal(t, 200, status)
		require.True(t, bytes.Equal(body, files[0]))
		status, headers, body := download(t, "GET", second, "member", nil)
		require.Equal(t, 200, status)
		require.True(t, bytes.Equal(body, files[1]))
		etag := headers.Get("ETag")
		require.NotEmpty(t, etag)
		assert.Equal(t, `attachment; filename="task-result-2.bin"`, headers.Get("Content-Disposition"))
		status, h, body := download(t, "GET", first, "member", http.Header{"Range": {"bytes=2097150-"}})
		require.Equal(t, 206, status)
		assert.Equal(t, []byte("aa"), body)
		assert.True(t, organizationPrivateNoStore(h.Values("Cache-Control")))
		status, h, _ = download(t, "GET", first, "member", http.Header{"Range": {"bytes=2097152-"}})
		assert.Equal(t, 416, status)
		assert.True(t, organizationPrivateNoStore(h.Values("Cache-Control")))
		status, _, body = download(t, "HEAD", second, "member", nil)
		require.Equal(t, 200, status)
		assert.Empty(t, body)
		status, _, body = download(t, "GET", second, "member", http.Header{"If-None-Match": {etag}})
		require.Equal(t, 304, status)
		assert.Empty(t, body)
		status, headers, _ = download(t, "GET", strings.Replace(second, fmt.Sprintf("/%d/", f.orgA), fmt.Sprintf("/%d/", f.orgB), 1), "foreign", nil)
		assert.Equal(t, 404, status)
		assert.Empty(t, headers.Get("ETag"))
		t.Run("revocation during file read", func(t *testing.T) {
			observed, resume := make(chan struct{}), make(chan struct{})
			var release sync.Once
			var delivered atomic.Bool
			const callback = "test:organization-file-read"
			require.NoError(t, f.db.Callback().Query().After("gorm:query").Register(callback, func(tx *gorm.DB) {
				if tx.Statement.Table == "organization_task_files" && tx.Error == nil && delivered.CompareAndSwap(false, true) {
					close(observed)
					<-resume
				}
			}))
			defer func() {
				release.Do(func() { close(resume) })
				require.NoError(t, f.db.Callback().Query().Remove(callback))
			}()
			req, err := http.NewRequestWithContext(t.Context(), "GET", f.server.URL+second, nil)
			require.NoError(t, err)
			req.Header.Set("Authorization", "Bearer "+f.bearer["member"])
			req.Header.Set("If-None-Match", etag)
			type response struct {
				status  int
				headers http.Header
				err     error
			}
			done := make(chan response, 1)
			go func() {
				resp, err := f.client.Do(req)
				if err != nil {
					done <- response{err: err}
					return
				}
				defer resp.Body.Close()
				done <- response{status: resp.StatusCode, headers: resp.Header}
			}()
			select {
			case <-observed:
			case <-time.After(5 * time.Second):
				t.Fatal("file query did not reach the authorization boundary")
			}
			membership := f.db.Model(&model.OrganizationMember{}).Where("organization_id = ? AND user_id = ?", f.orgA, cfg.Actor)
			require.NoError(t, membership.UpdateColumn("removed_at", 1).Error)
			release.Do(func() { close(resume) })
			res := <-done
			require.NoError(t, res.err)
			assert.Equal(t, 404, res.status)
			assert.Empty(t, res.headers.Get("ETag"))
			assert.Empty(t, res.headers.Get("Content-Disposition"))
			require.NoError(t, membership.UpdateColumn("removed_at", 0).Error)
		})
		row := f.db.Model(&model.OrganizationTaskFile{}).Where("task_row_id = ? AND position = ?", task.TaskRowID, 2)
		require.NoError(t, row.UpdateColumn("data", files[0]).Error)
		status, headers, _ = download(t, "GET", second, "member", http.Header{"If-None-Match": {etag}})
		assert.Equal(t, 404, status)
		assert.Empty(t, headers.Get("ETag"))
		require.ErrorIs(t, organizationFixtureTaskLease(t, task.Charge.PolicyHash).FinishOrganizationTaskFiles(t.Context(), task, 40, files), model.ErrOrganizationConflict)
		require.NoError(t, row.UpdateColumn("data", files[1]).Error)
		require.NoError(t, f.db.Where("task_row_id = ? AND position = ?", task.TaskRowID, 2).Delete(&model.OrganizationTaskFile{}).Error)
		status, headers, _ = download(t, "HEAD", second, "member", nil)
		assert.Equal(t, 404, status)
		assert.Empty(t, headers.Get("Content-Disposition"))
		require.ErrorIs(t, organizationFixtureTaskLease(t, task.Charge.PolicyHash).FinishOrganizationTaskFiles(t.Context(), task, 40, files), model.ErrOrganizationConflict)
		check(t, task, model.OrganizationChargeSettled, 460, 0, 1)
	})

	t.Run("invalid file sets preserve the reservation", func(t *testing.T) {
		base, pending := submit(t, "000000000002")
		for variant := int32(1); variant <= 5; variant++ {
			mode.Store(variant)
			require.ErrorIs(t, pollOrganizationTaskFixture(t, policy), service.ErrOrganizationChargeUnconfirmed, "variant %d", variant)
			check(t, pending, model.OrganizationChargeDispatched, 460, 60, 0)
		}
		status, _, _ := f.request(t, "GET", base, "member", "", nil)
		assert.Equal(t, 404, status)
	})
}

// A caller-owned test binary drives the real application bootstrap against its
// temporary database. The fake adapter and both masters share one network
// namespace; no application, credentials, or database are supplied from outside.
func TestOrganizationTaskRuntimeWiring(t *testing.T) {
	binary := os.Getenv("NEWAPI_ORGANIZATION_TASK_APP_BINARY")
	if binary == "" {
		t.Skip("requires the isolated candidate application binary")
	}
	require.Equal(t, "isolated-ci", os.Getenv("NEWAPI_TEST_PROFILE"))
	require.True(t, filepath.IsAbs(binary))
	require.FileExists(t, binary)

	f := newOrganizationHTTPFixture(t)
	actor := f.users["member"]
	require.NoError(t, f.db.AutoMigrate(&model.SystemTaskLock{}, &model.OrganizationCharge{}))
	require.NoError(t, f.db.Create(&model.OrganizationWallet{OrganizationID: f.orgA, Balance: 250}).Error)
	require.NoError(t, f.db.Create(&model.OrganizationWallet{OrganizationID: f.orgB, Balance: 80}).Error)
	require.NoError(t, f.db.Model(&model.User{}).Where("id = ?", actor.Id).UpdateColumn("quota", 123).Error)

	const namespace = "issue8-persistent-loopback-fixture"
	const trustedOrigin = "https://issue8.test.invalid"
	token, err := common.GenerateRandomCharsKey(48)
	require.NoError(t, err)
	var subjects sync.Map
	var sends, polls, pollMode, concurrent, maxConcurrent atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var envelope struct {
			Namespace string
			Input     common.RawMessage
		}
		if req.Method != http.MethodPost || req.Header.Get("Authorization") != "Bearer "+token ||
			common.DecodeJson(io.LimitReader(req.Body, 8192), &envelope) != nil || envelope.Namespace != namespace {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		handle := func(id int64) string { return "task-" + strconv.FormatInt(id, 10) }
		observedNamespace := namespace
		var reply any
		switch req.URL.Path {
		case "/submit":
			var input service.OrganizationWalletSyncDispatch
			if common.Unmarshal(envelope.Input, &input) != nil || input.ChargeID <= 0 ||
				input.Model != "synthetic-async" || input.MaxUnits != 6 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			sends.Add(1)
			subjects.Store(input.ChargeID, input.Text)
			if input.Text == "lost acknowledgement" {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			reply = service.OrganizationTaskAcceptance{ChargeID: input.ChargeID, UpstreamID: handle(input.ChargeID)}
		case "/poll":
			defer concurrent.Add(-1)
			for active := concurrent.Add(1); ; {
				old := maxConcurrent.Load()
				if active <= old || maxConcurrent.CompareAndSwap(old, active) {
					break
				}
			}
			var input service.OrganizationTaskQuery
			if common.Unmarshal(envelope.Input, &input) != nil || input.UpstreamID != handle(input.ChargeID) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			text, ok := subjects.Load(input.ChargeID)
			if !ok || text == "lost acknowledgement" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			polls.Add(1)
			out := service.OrganizationTaskOutcome{ChargeID: input.ChargeID, UpstreamID: input.UpstreamID}
			switch pollMode.Load() {
			case 1:
				if text == "release" {
					// The case-aliased refund flag is ambiguous. It must
					// not release the reservation before a valid receipt.
					_, _ = fmt.Fprintf(w, `{"namespace":%q,"result":{"ChargeID":%d,"UpstreamID":%q,"Terminal":true,"NoCharge":false,"nocharge":true}}`,
						namespace, input.ChargeID, input.UpstreamID)
					return
				}
				observedNamespace = "different-adapter-namespace"
			case 2:
				out.Terminal = true
				if text == "release" {
					out.NoCharge = true
				} else {
					units := int64(4)
					out.Units = &units
					out.Artifacts = [][]byte{[]byte("first"), []byte("second")}
				}
			}
			reply = out
		default:
			w.WriteHeader(http.StatusNotFound)
			return
		}
		raw, err := common.Marshal(map[string]any{"namespace": observedNamespace, "result": reply})
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(raw)
	}))
	t.Cleanup(upstream.Close)

	policy, err := common.Marshal(map[string]any{
		"organization_id": f.orgA, "actor_user_id": actor.Id, "endpoint": upstream.URL, "namespace": namespace,
		"model": "synthetic-async", "max_units": 6, "quota_per_unit": 10, "timeout_seconds": 4, "artifact_sets": true,
	})
	require.NoError(t, err)
	runtime, err := service.NewOrganizationTaskRuntime("drain", string(policy), token)
	require.NoError(t, err)
	require.Nil(t, runtime.SubmissionPolicy())
	other, err := service.NewOrganizationTaskRuntime("drain", strings.ReplaceAll(string(policy), namespace, namespace+"-other"), token)
	require.NoError(t, err)
	require.NotEqual(t, runtime.Type(), other.Type())
	_, err = service.NewOrganizationTaskRuntime("drain", strings.ReplaceAll(string(policy), upstream.URL, "https://issue8.test.invalid"), token)
	require.Error(t, err)

	client := &http.Client{Timeout: 4 * time.Second}
	start := func(name, mode string) (string, func()) {
		return f.startTaskNode(t, binary, name, mode, string(policy), token)
	}

	path := fmt.Sprintf("/api/organizations/%d/tasks", f.orgA)
	payload := func(key int, input string) []byte {
		raw, err := common.Marshal(map[string]string{
			"request_id": fmt.Sprintf("92000000-0000-4000-8000-%012d", key), "text": input,
		})
		require.NoError(t, err)
		return raw
	}
	request := func(base, method, route, user, origin string, body []byte) (int, []byte) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, base+route, bytes.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+f.bearer[user])
		req.Header.Set("Origin", origin)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		response, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		require.NoError(t, err)
		return resp.StatusCode, response
	}
	post := func(base, user, origin string, key int, input string) (int, []byte) {
		return request(base, http.MethodPost, path, user, origin, payload(key, input))
	}
	wallet := func(org int64) model.OrganizationWallet {
		t.Helper()
		var w model.OrganizationWallet
		require.NoError(t, f.db.Where("organization_id = ?", org).First(&w).Error)
		return w
	}
	root, stopOff := start("issue8-off", "off")
	code, _ := post(root, "member", trustedOrigin, 1, "settle")
	require.Equal(t, http.StatusNotFound, code)
	assert.Zero(t, sends.Load())
	stopOff()

	a, stopA := start("issue8-submit", "submit")
	code, _ = post(a, "member", "https://untrusted.test.invalid", 1, "settle")
	require.Equal(t, http.StatusForbidden, code)
	code, _ = post(a, "foreign", trustedOrigin, 1, "settle")
	require.Equal(t, http.StatusForbidden, code)
	code, first := post(a, "member", trustedOrigin, 1, "settle")
	require.Equal(t, http.StatusAccepted, code)
	code, repeat := post(a, "member", trustedOrigin, 1, "settle")
	require.Equal(t, http.StatusAccepted, code)
	assert.JSONEq(t, string(first), string(repeat))
	code, _ = post(a, "member", trustedOrigin, 2, "release")
	require.Equal(t, http.StatusAccepted, code)
	code, _ = post(a, "member", trustedOrigin, 3, "lost acknowledgement")
	require.Equal(t, http.StatusBadGateway, code)
	require.EqualValues(t, 3, sends.Load())
	assert.EqualValues(t, 180, wallet(f.orgA).Reserved)

	b, _ := start("issue8-drain", "drain")
	code, _ = post(b, "member", trustedOrigin, 4, "settle")
	require.Equal(t, http.StatusNotFound, code)
	pollMode.Store(1)
	require.Eventually(t, func() bool {
		var count int64
		err := f.db.Model(&model.SystemTask{}).Where("type = ? AND status = ?", runtime.Type(), model.SystemTaskStatusFailed).Count(&count).Error
		return err == nil && count > 0
	}, 36*time.Second, 200*time.Millisecond, "bad namespace and ambiguous refund receipt must fail their leased pass")
	assert.EqualValues(t, 180, wallet(f.orgA).Reserved)
	stopA()
	require.NoError(t, f.db.Model(&model.OrganizationMember{}).Where("organization_id = ? AND user_id = ?", f.orgA, actor.Id).
		UpdateColumn("removed_at", time.Now().Unix()).Error)
	pollMode.Store(2)

	require.Eventually(t, func() bool {
		var w model.OrganizationWallet
		err := f.db.Where("organization_id = ?", f.orgA).First(&w).Error
		return err == nil && w.Balance == 210 && w.Reserved == 60
	}, 65*time.Second, 250*time.Millisecond, "drain master must settle and release the original wallet")
	require.Positive(t, polls.Load())
	assert.EqualValues(t, 1, maxConcurrent.Load())
	assert.EqualValues(t, 3, sends.Load())
	assert.EqualValues(t, 80, wallet(f.orgB).Balance)
	assert.Zero(t, wallet(f.orgB).Reserved)
	var personal model.User
	require.NoError(t, f.db.First(&personal, actor.Id).Error)
	assert.EqualValues(t, 123, personal.Quota)
	var data struct {
		Data struct {
			Row string `json:"task_row_id"`
		} `json:"data"`
	}
	require.NoError(t, common.Unmarshal(first, &data))
	require.NotEmpty(t, data.Data.Row)
	code, raw := request(b, http.MethodGet, path+"/"+data.Data.Row+"/artifacts", "owner", trustedOrigin, nil)
	require.Equal(t, http.StatusOK, code)
	assert.Contains(t, string(raw), "result-1")
	assert.Contains(t, string(raw), "result-2")
	for i, want := range []string{"first", "second"} {
		code, raw := request(b, http.MethodGet, path+"/"+data.Data.Row+"/artifacts/result-"+strconv.Itoa(i+1)+"/content", "owner", trustedOrigin, nil)
		require.Equal(t, http.StatusOK, code)
		assert.Equal(t, want, string(raw))
	}
	t.Log("normal binary: off, guarded submit, durable drain takeover and original wallet settled")
}

func TestOrganizationTaskSettlementHandoff(t *testing.T) {
	f := newOrganizationHTTPFixture(t)
	require.NoError(t, f.db.AutoMigrate(&model.SystemTask{}, &model.SystemTaskLock{}, &model.OrganizationCharge{}, &model.OrganizationTaskFile{}))
	require.NoError(t, f.db.Create(&model.OrganizationWallet{OrganizationID: f.orgA, Balance: 250}).Error)
	actor := f.users["member"]
	files := [][]byte{[]byte("synthetic result")}
	units := int64(4)
	var polls atomic.Int32
	adapter := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q service.OrganizationTaskQuery
		var result any
		if common.DecodeJson(r.Body, &q) != nil {
			http.Error(w, "invalid input", http.StatusBadRequest)
			return
		}
		switch r.URL.Path {
		case "/submit":
			result = service.OrganizationTaskAcceptance{ChargeID: q.ChargeID, UpstreamID: "fixture-task"}
		case "/poll":
			polls.Add(1)
			result = service.OrganizationTaskOutcome{ChargeID: q.ChargeID, UpstreamID: q.UpstreamID, Terminal: true, Units: &units, Artifacts: files}
		default:
			http.NotFound(w, r)
			return
		}
		body, err := common.Marshal(result)
		if err == nil {
			_, _ = w.Write(body)
		}
	}))
	t.Cleanup(adapter.Close)
	cfg := organizationTaskWorkerFixture{Kind: f.mainKind, DSN: f.mainDSN, Endpoint: adapter.URL, Org: f.orgA, Actor: actor.Id, ArtifactSets: true}
	policy := organizationTaskFixturePolicy(t, cfg)
	who := service.AuthIdentity{UserID: actor.Id, SessionID: f.sids["member"], UserAuthVersion: 1, SessionVersion: 1}
	receipt, err := service.SubmitOrganizationWalletTask(t.Context(), who, f.orgA, "71000000-0000-4000-8000-000000008008", "synthetic task", policy)
	require.NoError(t, err)
	taskType := model.OrganizationTaskPollType(receipt.Charge.PolicyHash)
	claim := func(owner string) model.OrganizationTaskLease {
		task, err := model.CreateSystemTask(taskType, nil, nil)
		require.NoError(t, err)
		task, ok, err := model.ClaimSystemTask(task.ID, taskType, owner, time.Now().Add(time.Minute).Unix())
		require.NoError(t, err)
		require.True(t, ok)
		return model.OrganizationTaskLease{TaskID: task.TaskID, RunnerID: owner}
	}

	// Both independent worker processes stop after validating the synthetic
	// terminal receipt, at BeginTx, before either can issue a settlement write.
	start := func(lease model.OrganizationTaskLease) func(string) {
		ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
		t.Cleanup(cancel)
		ready, childReady, err := os.Pipe()
		require.NoError(t, err)
		childResume, resume, err := os.Pipe()
		require.NoError(t, err)
		for _, pipe := range []*os.File{ready, childReady, childResume, resume} {
			t.Cleanup(func() { _ = pipe.Close() })
		}
		cfg.Lease = &lease
		input, err := common.Marshal(cfg)
		require.NoError(t, err)
		binary, err := os.Executable()
		require.NoError(t, err)
		cmd := exec.CommandContext(ctx, binary, "-test.run", "^TestOrganizationWalletTaskPollProcess$", "-test.v")
		cmd.Env = append(os.Environ(), "NEWAPI_ORGANIZATION_TASK_POLL_CHILD=issue8-de-20261128")
		cmd.Stdin = bytes.NewReader(input)
		cmd.ExtraFiles = []*os.File{childReady, childResume}
		var output bytes.Buffer
		cmd.Stdout, cmd.Stderr = &output, &output
		require.NoError(t, cmd.Start())
		require.NoError(t, childReady.Close())
		require.NoError(t, childResume.Close())
		done := make(chan error, 1)
		go func() { done <- cmd.Wait(); close(done) }()
		t.Cleanup(func() { cancel(); <-done })
		require.NoError(t, ready.SetReadDeadline(time.Now().Add(8*time.Second)))
		var signal [1]byte
		_, err = io.ReadFull(ready, signal[:])
		require.NoError(t, err, "worker did not reach the settlement transaction")
		return func(want string) {
			_, err := resume.Write([]byte{1})
			require.NoError(t, err)
			err = <-done
			require.NoError(t, err, "%s", output.String())
			require.Contains(t, output.String(), "POLL_RESULT="+want)
		}
	}
	type state struct {
		Task    model.Task
		Wallet  model.OrganizationWallet
		Charge  model.OrganizationCharge
		Files   []model.OrganizationTaskFile
		Entries []model.OrganizationWalletEntry
	}
	read := func() (s state) {
		require.NoError(t, f.db.First(&s.Task, receipt.TaskRowID).Error)
		require.NoError(t, f.db.First(&s.Wallet, receipt.Charge.WalletID).Error)
		require.NoError(t, f.db.First(&s.Charge, receipt.Charge.ID).Error)
		require.NoError(t, f.db.Where("task_row_id = ?", receipt.TaskRowID).Order("position").Find(&s.Files).Error)
		require.NoError(t, f.db.Where("organization_id = ?", f.orgA).Order("id").Find(&s.Entries).Error)
		return
	}
	before := read()
	require.Equal(t, model.TaskBillingReady, before.Task.BillingState)
	require.Equal(t, model.OrganizationChargeDispatched, before.Charge.State)
	require.EqualValues(t, 60, before.Wallet.Reserved)
	require.Empty(t, before.Files)
	a := claim("worker-a")
	resumeA := start(a)
	require.EqualValues(t, 1, polls.Load())
	require.NoError(t, model.FinishSystemTask(a.TaskID, a.RunnerID, model.SystemTaskStatusFailed, nil, "fixture handoff"))
	b := claim("worker-b")
	resumeB := start(b)
	require.EqualValues(t, 2, polls.Load())
	resumeA("lease_lost")
	require.Equal(t, before, read(), "stale holder changed persisted business state")
	resumeB("settled")
	after := read()
	require.Equal(t, model.TaskBillingSettled, after.Task.BillingState)
	require.Equal(t, model.OrganizationChargeSettled, after.Charge.State)
	require.EqualValues(t, 210, after.Wallet.Balance)
	require.Zero(t, after.Wallet.Reserved)
	require.EqualValues(t, 40, after.Task.Quota)
	require.Equal(t, before.Task.BillingRevision+1, after.Task.BillingRevision)
	require.Len(t, after.Files, 1)
	require.Equal(t, files[0], after.Files[0].Data)
	require.NoError(t, b.FinishOrganizationTaskFiles(t.Context(), receipt, 40, files))
	require.Equal(t, after, read(), "replaying the receipt changed persisted business state")
	t.Log("two worker processes reached settlement before BeginTx; A refused after lease transfer with no persisted changes; B settled 40 once, one artifact, replay unchanged")
}

func (f *organizationHTTPFixture) startTaskNode(t *testing.T, binary, name, mode, policy, token string) (string, func()) {
	t.Helper()
	socket, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	base := "http://" + socket.Addr().String()
	port := strconv.Itoa(socket.Addr().(*net.TCPAddr).Port)
	require.NoError(t, socket.Close())

	cmd := exec.Command(binary)
	cmd.Dir = t.TempDir()
	cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=" + cmd.Dir,
		"PORT=" + port, "NODE_TYPE=master", "NODE_NAME=" + name,
		"SESSION_SECRET=" + common.SessionSecret, "SESSION_COOKIE_SECURE=true", "SESSION_COOKIE_TRUSTED_URL=https://issue8.test.invalid",
		"CHANNEL_UPSTREAM_MODEL_UPDATE_TASK_ENABLED=false", "UPDATE_TASK=false", "TASK_PLUGIN_ENABLED=false",
		"ORGANIZATION_TASK_MODE=" + mode, "ORGANIZATION_TASK_POLICY=" + policy, "ORGANIZATION_TASK_ADAPTER_TOKEN=" + token}
	if f.mainKind == "sqlite" {
		cmd.Env = append(cmd.Env, "SQLITE_PATH="+f.mainDSN+"?_pragma=busy_timeout(5000)")
	} else {
		cmd.Env = append(cmd.Env, "SQL_DSN="+f.mainDSN)
	}
	logFile, err := os.OpenFile(filepath.Join(cmd.Dir, "app.log"), os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	require.NoError(t, err)
	cmd.Stdout, cmd.Stderr = logFile, logFile
	require.NoError(t, cmd.Start())
	require.NoError(t, logFile.Close())
	stop := sync.OnceFunc(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	t.Cleanup(stop)
	require.Eventually(t, func() bool {
		resp, err := f.client.Get(base + "/api/status")
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}, 30*time.Second, 100*time.Millisecond, "normal application boot for %s", name)
	return base, stop
}

func TestOrganizationTaskReceiptRecovery(t *testing.T) {
	binary := os.Getenv("NEWAPI_ORGANIZATION_TASK_APP_BINARY")
	if binary == "" {
		t.Skip("requires the isolated candidate application binary")
	}
	require.Equal(t, "isolated-ci", os.Getenv("NEWAPI_TEST_PROFILE"))
	f := newOrganizationHTTPFixture(t)
	require.NoError(t, f.db.AutoMigrate(&model.OrganizationCharge{}, &model.SystemTaskLock{}))
	require.NoError(t, f.db.Create(&model.OrganizationWallet{OrganizationID: f.orgA, Balance: 500}).Error)
	token, err := common.GenerateRandomCharsKey(48)
	require.NoError(t, err)
	const namespace = "receipt-recovery-fixture"
	type acceptance struct {
		service.OrganizationTaskLookupResult
		Subject string
	}
	registry := t.TempDir()
	var valid atomic.Bool
	var sends, polls atomic.Int32
	var invalidQueries sync.Map
	adapter := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var env struct {
			Namespace string
			Input     common.RawMessage
		}
		if r.Method != "POST" || r.Header.Get("Authorization") != "Bearer "+token || common.DecodeJson(r.Body, &env) != nil || env.Namespace != namespace {
			http.Error(w, "bad envelope", 400)
			return
		}
		var q service.OrganizationTaskQuery
		if common.Unmarshal(env.Input, &q) != nil || q.ChargeID <= 0 {
			http.Error(w, "bad ref", 400)
			return
		}
		path := filepath.Join(registry, strconv.FormatInt(q.ChargeID, 10))
		var answer any
		if r.URL.Path == "/submit" {
			sends.Add(1)
			var submission service.OrganizationWalletSyncDispatch
			if common.Unmarshal(env.Input, &submission) != nil || len(submission.BindingHash) != 64 {
				http.Error(w, "missing binding", 400)
				return
			}
			record := acceptance{service.OrganizationTaskLookupResult{ChargeID: q.ChargeID, BindingHash: submission.BindingHash, UpstreamID: common.NewRequestId(), Matches: 1}, submission.Text}
			raw, err := common.Marshal(record)
			file, openErr := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if err != nil || openErr != nil {
				http.Error(w, "duplicate admission", 409)
				return
			}
			_, writeErr := file.Write(raw)
			closeErr := file.Close()
			if writeErr != nil || closeErr != nil {
				http.Error(w, "registry write failed", 500)
				return
			}
			if record.Subject == "lost-ack" {
				conn, _, err := w.(http.Hijacker).Hijack()
				if err == nil {
					_ = conn.Close()
				}
				return
			}
			answer = service.OrganizationTaskAcceptance{ChargeID: q.ChargeID, UpstreamID: record.UpstreamID}
		} else {
			raw, err := os.ReadFile(path)
			var record acceptance
			if err != nil || common.Unmarshal(raw, &record) != nil {
				http.Error(w, "no receipt", 404)
				return
			}
			switch r.URL.Path {
			case "/lookup":
				fields, err := common.DecodeRawJSONObject(env.Input)
				if err != nil || len(fields) != 1 || fields["ChargeID"] == nil {
					http.Error(w, "lookup requires only original ref", 400)
					return
				}
				if !valid.Load() {
					if record.Subject == "lost-ack" {
						record.Matches = 2
					} else {
						record.BindingHash = strings.Repeat("0", 64)
					}
					invalidQueries.Store(record.Subject, true)
				}
				answer = record.OrganizationTaskLookupResult
			case "/poll":
				if q.UpstreamID != record.UpstreamID {
					http.Error(w, "unexpected handle", 400)
					return
				}
				polls.Add(1)
				units := int64(3)
				answer = service.OrganizationTaskOutcome{ChargeID: q.ChargeID, UpstreamID: q.UpstreamID, Terminal: true, Units: &units, Artifacts: [][]byte{[]byte(record.Subject)}}
			default:
				http.NotFound(w, r)
				return
			}
		}
		body, err := common.Marshal(map[string]any{"namespace": namespace, "result": answer})
		if err == nil {
			_, _ = w.Write(body)
		}
	}))
	t.Cleanup(adapter.Close)
	policy, err := common.Marshal(map[string]any{"organization_id": f.orgA, "actor_user_id": f.users["member"].Id, "endpoint": adapter.URL, "namespace": namespace, "model": "synthetic-async", "max_units": 6, "quota_per_unit": 10, "timeout_seconds": 4, "artifact_sets": true, "receipt_lookup": true})
	require.NoError(t, err)
	base, stop := f.startTaskNode(t, binary, "receipt-submit", "submit", string(policy), token)
	post := func(key, subject string) int {
		t.Helper()
		raw, err := common.Marshal(map[string]string{"request_id": key, "text": subject})
		require.NoError(t, err)
		req, err := http.NewRequestWithContext(t.Context(), "POST", fmt.Sprintf("%s/api/organizations/%d/tasks", base, f.orgA), bytes.NewReader(raw))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", "https://issue8.test.invalid")
		req.Header.Set("Authorization", "Bearer "+f.bearer["member"])
		resp, err := f.client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		return resp.StatusCode
	}
	require.Equal(t, 502, post("92000000-0000-4000-8000-000000000103", "lost-ack"))
	// Reject only the ready transition in this disposable database.
	var trigger, drop string
	switch f.mainKind {
	case "sqlite":
		trigger = "CREATE TRIGGER reject_handle BEFORE UPDATE ON tasks WHEN NEW.billing_state='ready' BEGIN SELECT RAISE(ABORT, 'synthetic handle storage failure'); END"
		drop = "DROP TRIGGER reject_handle"
	case "mysql":
		trigger = "CREATE TRIGGER reject_handle BEFORE UPDATE ON tasks FOR EACH ROW BEGIN IF NEW.billing_state='ready' THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='synthetic handle storage failure'; END IF; END"
		drop = "DROP TRIGGER reject_handle"
	case "postgres":
		require.NoError(t, f.db.Exec("CREATE FUNCTION reject_handle() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.billing_state='ready' THEN RAISE EXCEPTION 'synthetic handle storage failure'; END IF; RETURN NEW; END $$").Error)
		trigger = "CREATE TRIGGER reject_handle BEFORE UPDATE ON tasks FOR EACH ROW EXECUTE FUNCTION reject_handle()"
		drop = "DROP TRIGGER reject_handle ON tasks"
	}
	require.NoError(t, f.db.Exec(trigger).Error)
	require.Equal(t, 500, post("92000000-0000-4000-8000-000000000105", "lost-bind"))
	stop()
	require.NoError(t, f.db.Exec(drop).Error)
	// A claimant whose deadline passed cannot bind even the genuine receipt.
	var first model.OrganizationCharge
	require.NoError(t, f.db.Where("organization_id = ?", f.orgA).First(&first).Error)
	var unbound model.Task
	require.NoError(t, f.db.Where("billing_ref = ?", fmt.Sprintf("organization-charge-%d", first.ID)).First(&unbound).Error)
	raw, err := os.ReadFile(filepath.Join(registry, strconv.FormatInt(first.ID, 10)))
	require.NoError(t, err)
	var accepted acceptance
	require.NoError(t, common.Unmarshal(raw, &accepted))
	stale := model.SystemTaskLock{Type: model.OrganizationTaskPollType(first.PolicyHash), TaskID: "expired-run", LockedBy: "former-worker", LockedUntil: time.Now().Add(-time.Minute).Unix()}
	require.NoError(t, f.db.Save(&stale).Error)
	lease := model.OrganizationTaskLease{TaskID: stale.TaskID, RunnerID: stale.LockedBy}
	dispatch := model.OrganizationTaskReceipt{Charge: first, TaskRowID: unbound.ID, PublicID: unbound.TaskID}
	require.ErrorIs(t, lease.RecoverOrganizationTaskHandle(t.Context(), dispatch, accepted.UpstreamID), model.ErrSystemTaskLockLost)
	require.NoError(t, f.db.Delete(&stale).Error)
	var highWater int64
	require.NoError(t, f.db.Model(&model.SystemTask{}).Select("COALESCE(MAX(id), 0)").Scan(&highWater).Error)
	invalidQueries.Clear()
	_, stopA := f.startTaskNode(t, binary, "receipt-drain-a", "drain", string(policy), token)
	_, stopB := f.startTaskNode(t, binary, "receipt-drain-b", "drain", string(policy), token)
	require.Eventually(t, func() bool {
		_, a := invalidQueries.Load("lost-ack")
		_, b := invalidQueries.Load("lost-bind")
		var failed int64
		return a && b && f.db.Model(&model.SystemTask{}).Where("id > ? AND type = ? AND status = ?", highWater, stale.Type, model.SystemTaskStatusFailed).Count(&failed).Error == nil && failed > 0
	}, 60*time.Second, 200*time.Millisecond)
	var tasks []model.Task
	require.NoError(t, f.db.Where("organization_id = ?", f.orgA).Order("id").Find(&tasks).Error)
	require.Len(t, tasks, 2)
	for _, task := range tasks {
		require.Equal(t, "dispatched", task.BillingState)
		require.Empty(t, task.PrivateData.UpstreamTaskID)
		require.EqualValues(t, 2, task.BillingRevision)
	}
	wallet := func() model.OrganizationWallet {
		t.Helper()
		var w model.OrganizationWallet
		require.NoError(t, f.db.Where("organization_id = ?", f.orgA).First(&w).Error)
		return w
	}
	held := wallet()
	require.EqualValues(t, 500, held.Balance)
	require.EqualValues(t, 120, held.Reserved)
	require.Zero(t, polls.Load())
	valid.Store(true)
	require.Eventually(t, func() bool {
		var n int64
		return f.db.Model(&model.Task{}).Where("organization_id = ? AND billing_state = ?", f.orgA, model.TaskBillingSettled).Count(&n).Error == nil && n == 2
	}, 90*time.Second, 200*time.Millisecond)
	stopA()
	stopB()
	var charges []model.OrganizationCharge
	require.NoError(t, f.db.Where("organization_id = ?", f.orgA).Order("id").Find(&charges).Error)
	require.Len(t, charges, 2)
	for i, c := range charges {
		var task model.Task
		require.NoError(t, f.db.First(&task, tasks[i].ID).Error)
		require.Equal(t, fmt.Sprintf("organization-charge-%d", c.ID), *task.BillingRef)
		raw, err := os.ReadFile(filepath.Join(registry, strconv.FormatInt(c.ID, 10)))
		require.NoError(t, err)
		var original acceptance
		require.NoError(t, common.Unmarshal(raw, &original))
		require.Equal(t, original.BindingHash, c.BindingHash)
		require.Equal(t, original.UpstreamID, task.PrivateData.UpstreamTaskID)
		require.EqualValues(t, 4, task.BillingRevision)
		require.EqualValues(t, 30, c.Actual)
		require.Equal(t, model.OrganizationChargeSettled, c.State)
		// The original submitter may resume after recovery and settlement.
		late := model.OrganizationTaskReceipt{Charge: c, TaskRowID: task.ID, PublicID: task.TaskID}
		require.NoError(t, model.RecordOrganizationTaskHandle(t.Context(), late, original.UpstreamID))
		require.ErrorIs(t, model.RecordOrganizationTaskHandle(t.Context(), late, "other-handle"), model.ErrOrganizationConflict)
		var unchanged model.Task
		require.NoError(t, f.db.First(&unchanged, task.ID).Error)
		require.Equal(t, task.BillingRevision, unchanged.BillingRevision)
		require.Equal(t, original.UpstreamID, unchanged.PrivateData.UpstreamTaskID)
		var unchangedCharge model.OrganizationCharge
		require.NoError(t, f.db.First(&unchangedCharge, c.ID).Error)
		require.Equal(t, c, unchangedCharge)
		t.Logf("%s ref organization-charge-%d: recovered original handle, revision 2 to 4, settled %d", original.Subject, c.ID, c.Actual)
		var files int64
		require.NoError(t, f.db.Model(&model.OrganizationTaskFile{}).Where("task_row_id = ?", task.ID).Count(&files).Error)
		require.EqualValues(t, 1, files)
	}
	final := wallet()
	require.EqualValues(t, 440, final.Balance)
	require.Zero(t, final.Reserved)
	require.EqualValues(t, 2, sends.Load())
	require.EqualValues(t, 2, polls.Load())
	t.Log("two original submissions; ambiguous and mismatched receipts held 120; both original handles bound once, two terminal polls and settlements; balance 440, reserved 0")
}

// signFixtureRejection follows the adapter contract independently of the verifier.
func signFixtureRejection(key ed25519.PrivateKey, namespace string, proof model.OrganizationTaskRejection) model.OrganizationTaskRejection {
	message := fmt.Sprintf(`["new-api/org-task/final-rejection/v1","%x",%d,"%s","confirmed-not-accepted",true,false,"%s",%d]`,
		namespace, proof.ChargeID, proof.BindingHash, proof.DecisionID, proof.DecidedAt)
	proof.Signature = hex.EncodeToString(ed25519.Sign(key, []byte(message)))
	return proof
}

func TestOrganizationTaskFinalRejection(t *testing.T) {
	binary := os.Getenv("NEWAPI_ORGANIZATION_TASK_APP_BINARY")
	if binary == "" {
		t.Skip("requires the isolated candidate application binary")
	}
	require.Equal(t, "isolated-ci", os.Getenv("NEWAPI_TEST_PROFILE"))
	f := newOrganizationHTTPFixture(t)
	require.NoError(t, f.db.AutoMigrate(&model.OrganizationCharge{}, &model.SystemTaskLock{}, &model.OrganizationTaskFile{}))
	require.NoError(t, f.db.Create(&model.OrganizationWallet{OrganizationID: f.orgA, Balance: 500}).Error)
	const ns = "denial-test"
	// Fixed synthetic key for the independently encoded Node.js/OpenSSL test vector.
	sk := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	pk := sk.Public().(ed25519.PublicKey)
	vector := model.OrganizationTaskRejection{Outcome: "confirmed-not-accepted", ChargeID: 7, BindingHash: strings.Repeat("a", 64), Final: true, DecisionID: "fixture:1", DecidedAt: 1796000000}
	vector = signFixtureRejection(sk, ns, vector)
	require.Equal(t, "d688206115172cc0e317453ec4ab1ce865fb693d127e7fd3b3df430438c6fbb6759e9ed86f50b5aa1c7c6a4c275027ea356c60fb1a7542d3f4c9af54d5fab509", vector.Signature)
	token, err := common.GenerateRandomCharsKey(48)
	require.NoError(t, err)
	var wire atomic.Value
	wire.Store("")
	var admissions sync.Map
	var acceptedCalls, polls atomic.Int32
	adapter := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Namespace string
			Input     service.OrganizationWalletSyncDispatch
		}
		if r.Method != "POST" || r.Header.Get("Authorization") != "Bearer "+token || common.DecodeJson(r.Body, &request) != nil || request.Namespace != ns {
			http.Error(w, "bad envelope", 400)
			return
		}
		switch r.URL.Path {
		case "/submit":
			if _, dup := admissions.LoadOrStore(request.Input.ChargeID, request.Input); dup {
				http.Error(w, "already decided", 409)
				return
			}
			acceptedCalls.Add(1)
			http.Error(w, "submit response unavailable", 503)
		case "/lookup":
			answer := wire.Load().(string)
			if answer == "" {
				http.Error(w, "lookup temporarily unavailable", 503)
				return
			}
			fmt.Fprintf(w, `{"namespace":"denial-test","result":%s}`, answer)
		default:
			polls.Add(1)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(adapter.Close)
	cfg := map[string]any{"organization_id": f.orgA, "actor_user_id": f.users["member"].Id, "endpoint": adapter.URL, "namespace": ns, "model": "synthetic", "max_units": 6, "quota_per_unit": 10, "timeout_seconds": 4, "receipt_lookup": true}
	config := func() string { b, e := common.Marshal(cfg); require.NoError(t, e); return string(b) }
	legacy, err := service.NewOrganizationTaskRuntime("submit", config(), token)
	require.NoError(t, err)
	cfg["rejection_public_key"] = hex.EncodeToString(pk)
	runtime, err := service.NewOrganizationTaskRuntime("submit", config(), token)
	require.NoError(t, err)
	require.Equal(t, legacy.Type(), runtime.Type())
	policy := *runtime.SubmissionPolicy()
	actor := service.AuthIdentity{UserID: f.users["member"].Id, SessionID: f.sids["member"], UserAuthVersion: 1, SessionVersion: 1}
	submit := func(n int) model.OrganizationTaskReceipt {
		_, e := service.SubmitOrganizationWalletTask(t.Context(), actor, f.orgA, fmt.Sprintf("92000000-0000-4000-8000-%012d", n), "synthetic denial", policy)
		require.ErrorIs(t, e, service.ErrOrganizationChargeUnconfirmed)
		var c model.OrganizationCharge
		require.NoError(t, f.db.Where("organization_id = ?", f.orgA).Last(&c).Error)
		var task model.Task
		require.NoError(t, f.db.Where("billing_ref = ?", fmt.Sprintf("organization-charge-%d", c.ID)).Take(&task).Error)
		return model.OrganizationTaskReceipt{Charge: c, TaskRowID: task.ID, PublicID: task.TaskID}
	}
	target := submit(301)
	signed := vector
	saved, ok := admissions.Load(target.Charge.ID)
	require.True(t, ok)
	signed.ChargeID = target.Charge.ID
	signed.BindingHash = saved.(service.OrganizationWalletSyncDispatch).BindingHash
	signed = signFixtureRejection(sk, ns, signed)
	lease := organizationFixtureTaskLease(t, target.Charge.PolicyHash)
	type state struct {
		Wallet model.OrganizationWallet
		Charge model.OrganizationCharge
		Task   model.Task
		Files  int64
	}
	read := func() (s state) {
		require.NoError(t, f.db.First(&s.Wallet, target.Charge.WalletID).Error)
		require.NoError(t, f.db.First(&s.Charge, target.Charge.ID).Error)
		require.NoError(t, f.db.First(&s.Task, target.TaskRowID).Error)
		require.NoError(t, f.db.Model(&model.OrganizationTaskFile{}).Where("task_row_id = ?", target.TaskRowID).Count(&s.Files).Error)
		return
	}
	held := read()
	require.EqualValues(t, 60, held.Wallet.Reserved)
	rejection := func(p model.OrganizationTaskRejection) string {
		b, e := common.Marshal(p)
		require.NoError(t, e)
		return string(b)
	}
	original := rejection(signed)
	badBinding := signed
	badBinding.BindingHash = strings.Repeat("f", 64)
	otherRef := signed
	otherRef.ChargeID++
	for _, tc := range []struct{ name, reply string }{
		{"unavailable", ""}, {"zero", fmt.Sprintf(`{"ChargeID":%d,"Matches":0}`, signed.ChargeID)},
		{"wrong-binding", rejection(signFixtureRejection(sk, ns, badBinding))}, {"wrong-ref", rejection(signFixtureRejection(sk, ns, otherRef))},
		{"wrong-namespace", rejection(signFixtureRejection(sk, "other", signed))}, {"bad-signature", strings.Replace(original, signed.Signature, strings.Repeat("0", 128), 1)},
		{"missing-false", strings.Replace(original, `"Billable":false,`, "", 1)}, {"null", strings.Replace(original, `"Billable":false`, `"Billable":null`, 1)},
		{"mixed", strings.Replace(original, "{", `{"Matches":1,`, 1)}, {"duplicate", strings.Replace(original, "{", `{"Final":true,`, 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire.Store(tc.reply)
			require.Error(t, service.PollOrganizationWalletTasks(t.Context(), policy, lease))
			require.Equal(t, held, read())
		})
	}
	wire.Store(original)
	require.Error(t, service.PollOrganizationWalletTasks(t.Context(), *legacy.SubmissionPolicy(), lease))
	require.ErrorIs(t, lease.ReleaseRejectedOrganizationTask(t.Context(), target, vector, ns, pk), model.ErrOrganizationConflict)
	stale := lease
	stale.RunnerID = "other-runner"
	require.ErrorIs(t, stale.ReleaseRejectedOrganizationTask(t.Context(), target, signed, ns, pk), model.ErrSystemTaskLockLost)
	require.Equal(t, held, read())

	failure := errors.New("fixture task update failure after wallet transition")
	var intercepted atomic.Bool
	const hook = "test:final_rejection_task_write"
	require.NoError(t, f.db.Callback().Update().Before("gorm:update").Register(hook, func(tx *gorm.DB) {
		if tx.Statement.Table == "tasks" {
			intercepted.Store(true)
			tx.AddError(failure)
		}
	}))
	err = service.PollOrganizationWalletTasks(t.Context(), policy, lease)
	require.NoError(t, f.db.Callback().Update().Remove(hook))
	require.ErrorIs(t, err, failure)
	require.True(t, intercepted.Load())
	require.Equal(t, held, read())

	require.NoError(t, f.db.Where("type = ?", runtime.Type()).Delete(&model.SystemTaskLock{}).Error)
	_, stop := f.startTaskNode(t, binary, "final-rejection-drain", "drain", config(), token)
	require.Eventually(t, func() bool {
		var n int64
		return f.db.Model(&model.OrganizationCharge{}).Where("id = ? AND state = ?", signed.ChargeID, model.OrganizationChargeReleased).Count(&n).Error == nil && n == 1
	}, 60*time.Second, 150*time.Millisecond)
	require.Eventually(t, func() bool {
		var n int64
		return f.db.Model(&model.SystemTaskLock{}).Where("type = ?", runtime.Type()).Count(&n).Error == nil && n == 0
	}, 8*time.Second, 100*time.Millisecond)
	stop()
	lease = organizationFixtureTaskLease(t, target.Charge.PolicyHash)
	final := read()
	require.EqualValues(t, 500, final.Wallet.Balance)
	require.Zero(t, final.Wallet.Reserved)
	require.Equal(t, model.OrganizationChargeReleased, final.Charge.State)
	require.Zero(t, final.Charge.Actual)
	require.Zero(t, final.Charge.RefundedAt)
	require.Positive(t, final.Charge.ReleasedAt)
	require.Equal(t, model.TaskStatus(model.TaskStatusFailure), final.Task.Status)
	require.Equal(t, model.TaskBillingSettled, final.Task.BillingState)
	require.Equal(t, held.Task.BillingRevision+1, final.Task.BillingRevision)
	require.Empty(t, final.Task.PrivateData.UpstreamTaskID)
	require.Zero(t, final.Files)
	require.Equal(t, &model.OrganizationTaskRejectionRecord{OrganizationTaskRejection: signed, Namespace: ns, PublicKey: hex.EncodeToString(pk)}, final.Task.PrivateData.OrganizationRejection)
	require.NoError(t, lease.ReleaseRejectedOrganizationTask(t.Context(), target, signed, ns, pk))
	changed := signed
	changed.DecidedAt++
	require.ErrorIs(t, lease.ReleaseRejectedOrganizationTask(t.Context(), target, signFixtureRejection(sk, ns, changed), ns, pk), model.ErrOrganizationConflict)
	require.ErrorIs(t, model.RecordOrganizationTaskHandle(t.Context(), target, "late-ack"), model.ErrOrganizationConflict)
	require.Equal(t, final, read())
	bound := submit(302)
	require.NoError(t, model.RecordOrganizationTaskHandle(t.Context(), bound, "accepted-first"))
	signed.ChargeID = bound.Charge.ID
	signed.BindingHash = bound.Charge.BindingHash
	require.ErrorIs(t, lease.ReleaseRejectedOrganizationTask(t.Context(), bound, signFixtureRejection(sk, ns, signed), ns, pk), model.ErrOrganizationConflict)
	var boundTask model.Task
	require.NoError(t, f.db.First(&boundTask, bound.TaskRowID).Error)
	require.Equal(t, "accepted-first", boundTask.PrivateData.UpstreamTaskID)
	require.Nil(t, boundTask.PrivateData.OrganizationRejection)
	require.EqualValues(t, 60, read().Wallet.Reserved)
	require.Zero(t, polls.Load())
	require.EqualValues(t, 2, acceptedCalls.Load())
	t.Log("signed rejection released 60 once, balance 500; failed task write rolled back; zero and unavailable held; duplicate, stale worker and both ACK orderings checked")
}
