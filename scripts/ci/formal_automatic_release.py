"""Opt-in unattended evidence validation, separate from historical human review."""
from hashlib import sha256
import io
from pathlib import Path
import re
import sys
import urllib.parse
from urllib.error import HTTPError
import urllib.request
import zipfile


SCHEMA = 'box-formal-automation/v1'
TERMINAL_SCHEMA = 'box-quality-automated-terminal/v1'
REF_PATTERN = r'refs/heads/codex/formal-quality-auto-v[1-9][0-9]*'
EVIDENCE_JOB = ('Verify automated private evidence', 'Verify admitted private evidence')
FINAL_JOB = ('Verify automated release subject', 'Verify admitted hosted and subject evidence')
NATIVE_STEP = 'Verify hosted jobs and authenticated exact-candidate quality'
SUBJECT_FIELDS = {'pull_number', 'base_sha', 'candidate_sha', 'candidate_tree'}
WINDOW = 1800
REGISTRATION_MAX = 3 * 3600
MAX_PACKAGE = 16 * 1024 * 1024


def load_admission(policy):
    return policy.consumer.evidence.decode(Path(__file__).with_name('formal_automatic_admission.json').read_bytes())


def intent(policy, admission, control):
    return policy.consumer.digest({'admission': admission, 'control': control})


def run_title(policy, admission, control):
    return 'Formal automatic ' + admission['mode'] + ' ' + intent(policy, admission, control)


def subject_identity(policy, admitted):
    return dict(repository=policy.REPOSITORY, repository_id=1423238398, head_repository_id=1423238398,
                **{key: admitted[key] for key in SUBJECT_FIELDS})


def validate_admission(policy, admission, *, release):
    require = policy.require
    require(admission['schema'] == SCHEMA and admission['mode'] == ('release' if release else 'shadow') and
            re.fullmatch(REF_PATTERN, admission['control_ref']), 'wrong automatic release mode or control ref')
    anchor = admission['anchor']
    for subject in (anchor, admission['subject']) if release else (anchor,):
        require(type(subject['pull_number']) is int and subject['pull_number'] > 0 and
                all(re.fullmatch('[a-f0-9]{40}', subject[key]) for key in SUBJECT_FIELDS - {'pull_number'}),
                'invalid automatic release subject')
    if not release:
        require(set(admission) == {'schema', 'mode', 'anchor', 'control_ref'}, 'invalid shadow admission')
        return
    require(set(admission) == {'schema', 'mode', 'anchor', 'control_ref', 'subject', 'hosted', 'archive', 'review',
                               'nonce', 'not_before', 'expires_at'} and
            set(admission['subject']) == SUBJECT_FIELDS | {'changed_files', 'premerge_sha'} and
            type(admission['subject']['changed_files']) is int and admission['subject']['changed_files'] > 0 and
            re.fullmatch('[a-f0-9]{40}', admission['subject']['premerge_sha']) and
            re.fullmatch('[a-f0-9]{32}', admission['nonce']) and
            type(admission['not_before']) is int and type(admission['expires_at']) is int and
            WINDOW <= admission['expires_at'] - admission['not_before'] <= REGISTRATION_MAX and
            admission['subject']['pull_number'] != anchor['pull_number'] and
            admission['subject']['candidate_sha'] != anchor['candidate_sha'] and
            admission['subject']['base_sha'] == anchor['merge_sha'] and
            admission['hosted']['workflow_blob'] == anchor['hosted']['workflow_blob'],
            'invalid registered release scope or hosted verifier')
    archive, review = admission['archive'], admission['review']
    require(set(archive) == {'commit', 'path', 'bytes', 'sha256'} and
            re.fullmatch('[a-f0-9]{40}', archive['commit']) and
            re.fullmatch(r'preparation/[a-zA-Z0-9_-]+[.]zip', archive['path']) and
            type(archive['bytes']) is int and 0 < archive['bytes'] <= MAX_PACKAGE and
            re.fullmatch('[a-f0-9]{64}', archive['sha256']), 'invalid registered private archive')
    require(set(review) == {'authority', 'source', 'sha256', 'scope'} and
            all(type(review[k]) is str and 0 < len(review[k]) <= 160 for k in ('authority', 'source', 'scope')) and
            re.fullmatch('[a-f0-9]{64}', review['sha256']), 'invalid registered independent decision')


def _anchor_facts(policy, reader, anchor):
    evidence = policy.consumer.evidence
    require = policy.require
    check = reader.check(anchor['check_id'])
    request = evidence.decode(check['output']['text'])
    require(check['id'] == anchor['check_id'] and
            policy.consumer.digest(request) == anchor['proof_sha256'] and
            request['schema'] in (policy.TERMINAL_SCHEMA_V33, TERMINAL_SCHEMA) and
            request['candidate_sha'] == anchor['candidate_sha'] and
            request['candidate_tree'] == anchor['candidate_tree'], 'wrong signed baseline result')
    identity = request['artifact']['identity']
    require(all(identity[k] == value for k, value in subject_identity(policy, anchor).items()) and
            request['hosted'] == anchor['hosted'], 'signed baseline subject changed')
    policy.validate_gate(check, request, completed=True)
    signed = evidence.github_time(check, 'completed_at')
    policy.validate_timed_artifact(request, signed)
    pr = reader.pull(anchor['pull_number'])
    merge = reader.commit(anchor['merge_sha'])
    require(pr['number'] == anchor['pull_number'] and pr['state'] == 'closed' and pr['merged'] is True and
            pr['base']['ref'] == 'main' and pr['base']['repo']['id'] == identity['repository_id'] and
            pr['head']['sha'] == anchor['candidate_sha'] and pr['merge_commit_sha'] == merge['sha'] == anchor['merge_sha'] and
            merge['tree']['sha'] == anchor['candidate_tree'] and
            [row['sha'] for row in merge['parents']] == [anchor['base_sha'], anchor['candidate_sha']],
            'wrong baseline merge')
    run_id, attempt = anchor['hosted']['run_id'], anchor['native_attempt']
    run = reader.run(run_id, attempt)
    require(run['id'] == run_id and run['run_attempt'] == attempt and run['workflow_id'] == policy.CI_WORKFLOW_ID and
            run['path'] == '.github/workflows/ci.yml' and run['event'] == 'pull_request' and
            run['head_sha'] == anchor['candidate_sha'] and
            run['repository']['id'] == run['head_repository']['id'] == identity['repository_id'] and
            run['status'] == 'completed' and run['conclusion'] == 'success', 'wrong baseline native run')
    gate = policy.successful_job(reader.jobs(run_id, attempt), policy.GATE, anchor['candidate_sha'], (NATIVE_STEP,))
    return check, request, identity, signed, gate, pr


def verify_anchor(policy, reader, anchor):
    evidence, require = policy.consumer.evidence, policy.require
    _, _, identity, signed, gate, pr = _anchor_facts(policy, reader, anchor)
    run_id, attempt = anchor['hosted']['run_id'], anchor['native_attempt']
    require(gate['id'] == anchor['native_job'] and gate['run_id'] == run_id and gate['run_attempt'] == attempt and
            signed <= evidence.github_time(gate, 'started_at') <= evidence.github_time(gate, 'completed_at') <=
            evidence.github_time(pr, 'merged_at') <= identity['release_expires_at'], 'wrong baseline gate timeline')



BASELINE_NAME = 'Box main recertification 308'
BASELINE_SCHEMA = 'box-main-recertification/v1'


def registered(policy, name):
    return policy.consumer.evidence.decode(Path(__file__).with_name(name).read_bytes())


def recovery(policy, admission):
    return dict(schema=BASELINE_SCHEMA, mode='shadow', control_ref=admission['control_ref'],
                enrollment=policy.consumer.digest(admission), nonce=admission['nonce'])


def read_main(policy, reader, sha):
    tip = policy.consumer.api('/repos/' + policy.REPOSITORY + '/git/ref/heads/main', reader._token)
    policy.require(tip['ref'] == 'refs/heads/main' and tip['object']['type'] == 'commit' and
                   tip['object']['sha'] == sha, 'main moved')


def verify_history(policy, reader, admission):
    require = policy.require
    record = registered(policy, 'main_recert.json')
    old = registered(policy, 'history304.json')
    a = record['anchor']
    require(policy.consumer.canonical(admission) == policy.consumer.canonical(load_admission(policy)) and
            a == admission['anchor'] and record['repository'] == policy.REPOSITORY and
            record['repository_id'] == 1423238398 and record['app'] == policy.consumer.APP and
            a['merge_sha'] == admission['subject']['base_sha'] and old['archive'] == record['prior_archive'],
            'wrong main enrollment')
    read_main(policy, reader, a['merge_sha'])
    check, request, identity, signed, gate, pr = _anchor_facts(policy, reader, a)
    require(request['artifact']['admission'] == old and request['artifact']['run_id'] == record['prior_run'] and
            identity['consumer_sha'] == record['prior_control'] and check['completed_at'] == record['signed'] and
            gate['id'] == a['native_job'] and gate['run_id'] == a['hosted']['run_id'] and
            gate['run_attempt'] == a['native_attempt'] and gate['started_at'] == record['gate_start'] and
            gate['completed_at'] == record['gate_end'] and pr['merged_at'] == record['merged'],
            'historical facts changed')
    stamp = policy.consumer.evidence.github_time
    require(signed <= stamp(gate,'started_at') <= stamp(gate,'completed_at') <=
            identity['release_expires_at'] == stamp(record,'expired') and
            stamp(pr,'merged_at') - identity['release_expires_at'] == record['late_seconds'] == 5446,
            'incorrect historical overrun')
    opened, done = verify_run(policy, reader, old, record['prior_run'], record['prior_control'],
                              old['control_ref'], signed, state='completed')
    require(opened == identity['release_not_before'] and done <= stamp(check,'started_at'),
            'unverified historical workflow')
    hosted = a['hosted']
    run = reader.run(hosted['run_id'], hosted['attempt'])
    require(run['workflow_id'] == policy.CI_WORKFLOW_ID and run['id'] == hosted['run_id'] and
            run['run_attempt'] == hosted['attempt'] and run['event'] == 'pull_request' and
            run['path'] == '.github/workflows/ci.yml' and run['head_sha'] == a['candidate_sha'] and
            run['repository']['id'] == run['head_repository']['id'] == record['repository_id'] and
            reader.hosted_workflow_blob(a['merge_sha']) == hosted['workflow_blob'] ==
            reader.hosted_workflow_blob(a['candidate_sha']), 'historical CI mismatch')
    policy.verify_hosted_job_steps(reader, hosted, a['candidate_sha'])


def baseline_checks(policy, reader, admission):
    path = '/repos/' + policy.REPOSITORY + '/commits/' + admission['anchor']['merge_sha']
    checks = policy.consumer.api(path + '/check-runs?' + urllib.parse.urlencode(
        dict(check_name=BASELINE_NAME, filter='all', per_page=100)), reader._token)
    policy.require(checks['total_count'] == len(checks['check_runs']) <= 1, 'ambiguous baseline')
    return checks['check_runs']


def proof(policy, reader, admission, control, run_id, now):
    shadow = recovery(policy, admission)
    opened, done = verify_run(policy, reader, shadow, run_id, control, admission['control_ref'], now, state='completed')
    policy.require(admission['not_before'] <= opened and opened + WINDOW <= admission['expires_at'],
                   'baseline run outside enrollment')
    return dict(schema=BASELINE_SCHEMA, name=BASELINE_NAME, main=admission['anchor']['merge_sha'],
                record=policy.consumer.digest(registered(policy, 'main_recert.json')), control=control,
                run_id=run_id, intent=intent(policy, shadow, control), opened=opened, done=done, expires=opened+WINDOW)


def validate_proof(policy, check, expected, now):
    stamp = policy.consumer.evidence.github_time
    policy.require(check['app']['id'] == policy.consumer.APP and check['app']['slug'] == 'new-api-box-formal' and
                   check['name'] == BASELINE_NAME and check['head_sha'] == expected['main'] and
                   check['status'] == 'completed' and check['conclusion'] == 'success' and
                   check['external_id'] == policy.consumer.digest(expected) and
                   policy.consumer.canonical(policy.consumer.evidence.decode(check['output']['text'])) ==
                   policy.consumer.canonical(expected) and expected['done'] <= stamp(check,'started_at') <=
                   stamp(check,'completed_at') <= now <= expected['expires'], 'invalid baseline proof')


def verify_bound(policy, reader, admission, control, now, before=None):
    verify_history(policy, reader, admission)
    checks = baseline_checks(policy, reader, admission)
    policy.require(len(checks) == 1, 'missing baseline proof')
    check = reader.check(checks[0]['id'])
    run_id = policy.consumer.evidence.decode(check['output']['text'])['run_id']
    expected = proof(policy, reader, admission, control, run_id, now)
    validate_proof(policy, check, expected, now)
    if before is not None:
        policy.require(policy.consumer.evidence.github_time(check,'completed_at') <= before, 'late baseline proof')
    read_main(policy, reader, expected['main'])
    return expected['expires']


def unique_run(policy, reader, active, control, run_id):
    query = urllib.parse.urlencode(dict(branch=active['control_ref'].removeprefix('refs/heads/'),per_page=100))
    path = f'/repos/{policy.REPOSITORY}/actions/workflows/{policy.FORMAL_WORKFLOW_ID}/runs?{query}'
    runs = policy.consumer.api(path, reader._token)
    matches = [run['id'] for run in runs['workflow_runs'] if
               run['display_title'] == run_title(policy, active, control)]
    policy.require(runs['total_count'] == len(runs['workflow_runs']) and matches == [run_id],
                   'duplicate or missing workflow intent')


def verify_subject(policy, reader, admission):
    subject = admission['subject']
    identity = subject_identity(policy, subject)
    repo = reader.repository()
    pr = reader.pull(identity['pull_number'])
    policy.require(repo['id'] == identity['repository_id'] and repo['full_name'] == identity['repository'] and
                   pr['number'] == identity['pull_number'] and pr['state'] == 'open' and pr['merged'] is False and
                   pr['draft'] is False and pr['changed_files'] == subject['changed_files'] and
                   pr['head']['repo']['id'] == pr['base']['repo']['id'] == identity['repository_id'] and
                   pr['head']['repo']['full_name'] == pr['base']['repo']['full_name'] == identity['repository'] and
                   pr['head']['sha'] == identity['candidate_sha'] and pr['base']['sha'] == identity['base_sha'] and
                   pr['base']['ref'] == 'main', 'registered automatic release subject changed')
    commit = reader.commit(identity['candidate_sha'])
    merge = reader.commit(subject['premerge_sha'])
    policy.require(commit['sha'] == identity['candidate_sha'] and commit['tree']['sha'] == identity['candidate_tree'] and
                   [p['sha'] for p in commit['parents']] == [identity['base_sha']] and
                   merge['sha'] == subject['premerge_sha'] and merge['tree']['sha'] == identity['candidate_tree'] and
                   [p['sha'] for p in merge['parents']] == [identity['base_sha'], identity['candidate_sha']],
                   'registered automatic release tree or premerge changed')
    policy.verify_hosted_jobs(reader, admission['hosted'], identity)


def fetch_archive(policy, archive, token):
    evidence = policy.consumer.evidence
    api_path = '/repos/' + evidence.EVIDENCE_REPOSITORY
    repo = policy.consumer.api(api_path, token)
    policy.require(repo['id'] == evidence.EVIDENCE_REPOSITORY_ID and repo['full_name'] == evidence.EVIDENCE_REPOSITORY and
                   repo['private'] is True, 'wrong private automatic release evidence repository')
    request = urllib.request.Request('https://api.github.com' + api_path + '/contents/' + archive['path'] +
        '?' + urllib.parse.urlencode({'ref': archive['commit']}), method='GET',
        headers={'Authorization': 'Bearer ' + token, 'Accept': 'application/vnd.github.raw+json',
                 'X-GitHub-Api-Version': '2022-11-28'})
    with urllib.request.build_opener(policy.consumer.NoRedirect).open(request, timeout=30) as response:
        return response.read(archive['bytes'] + 1)


def verify_private(policy, admission, fetch):
    require = policy.require
    if admission['mode'] == 'shadow':
        # Shadow rechecks the archived, independently reviewed bytes using the earlier contract.
        prior = policy.organization_task_fileset_delta
        require(admission['anchor']['candidate_sha'] == prior.HEAD, 'unsupported shadow archive')
        prior.validate_package(policy, fetch(prior.descriptor()))
        return
    if admission['control_ref'] == 'refs/heads/codex/formal-quality-auto-v21':
        verify_private(policy, registered(policy, 'history304.json'), fetch)
    descriptor = admission['archive']
    raw = fetch(descriptor)
    require(type(raw) is bytes and len(raw) == descriptor['bytes'] and sha256(raw).hexdigest() == descriptor['sha256'],
            'registered automatic release archive changed')
    with zipfile.ZipFile(io.BytesIO(raw)) as package:
        inventory = package.infolist()
        names = {item.filename for item in inventory}
        require(len(names) == len(inventory) and 'review.json' in names and
                sum(item.file_size for item in inventory) <= MAX_PACKAGE and
                all(re.fullmatch(r'[a-zA-Z0-9_-]+[.][a-zA-Z0-9]+', item.filename) for item in inventory),
                'unsafe automatic release evidence archive')
        if admission['control_ref'] == 'refs/heads/codex/formal-quality-auto-v21':
            require(package.read('main-recert.json') == Path(__file__).with_name('main_recert.json').read_bytes(),
                    'unreviewed baseline record')
        review_raw = package.read('review.json')
        approved = admission['review']
        require(sha256(review_raw).hexdigest() == approved['sha256'], 'registered independent review changed')
        decision = policy.consumer.evidence.decode(review_raw)
        members = {name: sha256(package.read(name)).hexdigest() for name in names - {'review.json'}}
        require(bool(members) and policy.consumer.canonical(decision) == policy.consumer.canonical({
            'verdict': 'ACCEPT_SCOPED', 'authority': approved['authority'], 'source': approved['source'],
            'scope': approved['scope'], 'subject': admission['subject'], 'hosted': admission['hosted'],
            'baseline_proof_sha256': admission['anchor']['proof_sha256'], 'members': members,
        }), 'independent automatic release decision does not cover the exact evidence')


def verify_run(policy, reader, admission, run_id, control, ref, now, *, state):
    evidence = policy.consumer.evidence
    require = policy.require
    run = reader.latest_run(run_id)
    repository_id = 1423238398
    if ref == 'refs/heads/codex/formal-quality-auto-v21':
        unique_run(policy, reader, admission, control, run_id)
    opened = evidence.github_time(run, 'created_at')
    require(ref == admission['control_ref'] and re.fullmatch('[a-f0-9]{40}', control) and
            run['id'] == run_id and run['run_attempt'] == 1 and run['workflow_id'] == policy.FORMAL_WORKFLOW_ID and
            run['path'] == evidence.WORKFLOW_PATH and run['event'] == 'workflow_dispatch' and
            run['head_branch'] == ref.removeprefix('refs/heads/') and run['head_sha'] == control and
            run['repository']['id'] == run['head_repository']['id'] == repository_id and
            run['repository']['full_name'] == policy.REPOSITORY and
            run['actor']['id'] == run['triggering_actor']['id'] == evidence.TRIGGER_ID and
            run['display_title'] == run_title(policy, admission, control) and
            opened <= now <= opened + WINDOW, 'wrong automatic workflow run')
    if admission['mode'] == 'release':
        require(admission['not_before'] <= opened and opened + WINDOW <= admission['expires_at'],
                'automatic release admission expired')
    if state != 'completed':
        require(run['status'] == 'in_progress' and run['conclusion'] is None, 'wrong active automatic run')
    if state == 'evidence':
        return opened, None

    jobs = reader.jobs(run_id, 1)
    first = policy.successful_job(jobs, EVIDENCE_JOB[0], control, (EVIDENCE_JOB[1],))
    first_started, first_finished = (evidence.github_time(first, key) for key in ('started_at', 'completed_at'))
    require(first['run_id'] == run_id and first['run_attempt'] == 1 and opened <= first_started <= first_finished <= now,
            'invalid first automatic job')
    if state == 'final':
        return opened, first_finished

    require(run['status'] == 'completed' and run['conclusion'] == 'success', 'automatic workflow did not pass')
    final = policy.successful_job(jobs, FINAL_JOB[0], control, (FINAL_JOB[1],))
    started, finished = (evidence.github_time(final, key) for key in ('started_at', 'completed_at'))
    updated = evidence.github_time(run, 'updated_at')
    require(final['id'] != first['id'] and final['run_id'] == run_id and final['run_attempt'] == 1 and
            first_finished <= started <= finished <= updated <= now, 'invalid automatic job order')
    return opened, updated



def report_rejection(phase, stage, error):
    stages = {'automatic_context', 'automatic_run', 'automatic_private_archive',
              'automatic_reference_anchor', 'automatic_subject', 'automatic_final_readback'}
    safe_stage = stage if stage in stages else 'automatic_context'
    http = f' http_status={error.code}' if isinstance(error, HTTPError) and 400 <= error.code <= 599 else ''
    print(f'AUTOMATIC_FORMAL_DIAGNOSTIC phase={phase} stage={safe_stage} rejected{http}', file=sys.stderr)

def verify_dispatch(policy, environment, state, *, clock):
    policy.reader_stage('automatic_context')
    admission = load_admission(policy)
    ref, control = environment['GITHUB_REF'], environment['BOX_AUTOMATIC_CONTROL_SHA']
    shadow = recovery(policy, admission)
    active = shadow if environment['BOX_AUTOMATIC_INTENT'] == intent(policy,shadow,control) else admission
    policy.require(environment['GITHUB_EVENT_NAME'] == 'workflow_dispatch' and
                   environment['GITHUB_REPOSITORY'] == policy.REPOSITORY and
                   environment['GITHUB_REPOSITORY_ID'] == '1423238398' and
                   environment['GITHUB_WORKFLOW_REF'] == policy.REPOSITORY + '/' +
                   policy.consumer.evidence.WORKFLOW_PATH + '@' + ref and
                   environment['GITHUB_SHA'] == environment['GITHUB_WORKFLOW_SHA'] == control and
                   environment['GITHUB_RUN_ATTEMPT'] == '1' and
                   environment['GITHUB_ACTOR_ID'] == str(policy.consumer.evidence.TRIGGER_ID) and
                   environment['BOX_AUTOMATIC_INTENT'] == intent(policy, active, control),
                   'wrong native automatic workflow dispatch')
    validate_admission(policy, admission, release=admission['mode'] == 'release')
    reader = policy.GitHubReader(environment['GITHUB_TOKEN'])
    run_id = int(environment['GITHUB_RUN_ID'])
    policy.reader_stage('automatic_run')
    opened, _ = verify_run(policy, reader, active, run_id, control, ref, int(clock()), state=state)
    if state == 'evidence':
        policy.reader_stage('automatic_private_archive')
        token = environment['BOX_FORMAL_EVIDENCE_TOKEN']
        policy.require(token and token != environment['GITHUB_TOKEN'], 'dedicated private evidence reader required')
        verify_private(policy, admission, lambda descriptor: fetch_archive(policy, descriptor, token))
    policy.reader_stage('automatic_reference_anchor')
    if active is shadow:
        verify_history(policy, reader, admission)
        policy.require(not baseline_checks(policy, reader, admission), 'baseline already certified')
    else:
        verify_bound(policy, reader, admission, control, int(clock()), opened)
    policy.reader_stage('automatic_subject')
    verify_subject(policy, reader, admission)
    policy.reader_stage('automatic_final_readback')
    verify_run(policy, reader, active, run_id, control, ref, int(clock()), state=state)
    return {'mode': active['mode'], 'phase': state, 'run_id': run_id}


def result(policy, admission, run_id, control, ref, opened):
    identity = dict(subject_identity(policy, admission['subject']), consumer_sha=control,
                    release_not_before=opened, release_expires_at=opened + WINDOW)
    return dict(schema=TERMINAL_SCHEMA, name=policy.PRIVATE_EVIDENCE_GATE, artifact={
        'identity': identity, 'admission': admission, 'control_ref': ref, 'run_id': run_id,
    }, repository=identity['repository'], repository_id=identity['repository_id'],
        candidate_sha=identity['candidate_sha'], candidate_tree=identity['candidate_tree'],
        admission_id=policy.consumer.digest(admission), invocation=policy.consumer.digest({
            'admission': admission, 'run_id': run_id, 'control': control,
        }), hosted=admission['hosted'], expires_at=identity['release_expires_at'])


def validate_result(policy, request, now):
    artifact = request['artifact']
    identity = artifact['identity']
    admission = artifact['admission']
    validate_admission(policy, admission, release=True)
    opened = identity['release_not_before']
    policy.require(type(artifact['run_id']) is int and artifact['run_id'] > 0 and
                   artifact['control_ref'] == admission['control_ref'] and
                   re.fullmatch('[a-f0-9]{40}', identity['consumer_sha']) and
                   type(opened) is int and type(now) is int and
                   admission['not_before'] <= opened <= now <= opened + WINDOW <= admission['expires_at'] and
                   policy.consumer.canonical(request) == policy.consumer.canonical(result(
                       policy, admission, artifact['run_id'], identity['consumer_sha'], artifact['control_ref'], opened)),
                   'unregistered or expired automated terminal result')


def verify_for_signing(policy, reader, fetch, run_id, control, ref, *, clock, staged_at=None):
    admission = load_admission(policy)
    validate_admission(policy, admission, release=True)
    verify_private(policy, admission, fetch)
    verify_subject(policy, reader, admission)
    opened, done = verify_run(policy, reader, admission, run_id, control, ref, int(clock()), state='completed')
    expires = verify_bound(policy, reader, admission, control, int(clock()), opened)
    policy.require(int(clock()) <= min(expires, opened+WINDOW), 'expired while verifying release')
    policy.require(staged_at is None or done <= staged_at, 'automatic result staged before verification')
    return result(policy, admission, run_id, control, ref, opened)


def verify_public(policy, request, check, environment, reader, *, clock):
    now = int(clock())
    validate_result(policy, request, now)
    artifact = request['artifact']
    admission, identity = artifact['admission'], artifact['identity']
    policy.require(policy.consumer.canonical(admission) == policy.consumer.canonical(load_admission(policy)),
                   'automatic result not enrolled in trusted reader')
    event = policy.ci_premerge_event(environment)
    hosted = request['hosted']
    attempt = environment.get('GITHUB_RUN_ATTEMPT', '')
    policy.require(environment['GITHUB_EVENT_NAME'] == 'pull_request' and
                   environment['GITHUB_RUN_ID'] == str(hosted['run_id']) and
                   re.fullmatch('[1-9][0-9]*', attempt) and int(attempt) >= hosted['attempt'] and
                   environment['GITHUB_SHA'] == admission['subject']['premerge_sha'],
                   'wrong native run for automated result')
    pull = event['pull_request']
    if pull['base']['sha'] != identity['base_sha']:
        policy.require(int(attempt) > hosted['attempt'], 'automatic native run base changed')
        # The exact original hosted merge commit is read and validated below.
        event = dict(event, pull_request=dict(pull, base=dict(pull['base'], sha=identity['base_sha'])))
    policy.validate_ci_evidence_reference(event, environment, identity)
    policy.validate_gate(check, request, completed=True)
    checks = reader.formal_quality_checks(identity['candidate_sha'], all_results=True)
    policy.require(len(checks) == 1 and policy.consumer.canonical(checks[0]) == policy.consumer.canonical(check),
                   'automated native reader did not find exactly one signed result')
    verify_subject(policy, reader, admission)
    policy._resolve_ci_candidate(event, environment, reader)
    now = int(clock())
    opened, done = verify_run(policy, reader, admission, artifact['run_id'], identity['consumer_sha'],
                              artifact['control_ref'], now, state='completed')
    evidence = policy.consumer.evidence
    expires = verify_bound(policy, reader, admission, identity['consumer_sha'], int(clock()), opened)
    policy.require(int(clock()) <= expires, 'expired baseline')
    evidence.check_times(check, identity, now)
    policy.require(opened == identity['release_not_before'] and
                   done <= evidence.github_time(check, 'started_at'), 'automated signature predates evidence')
    validate_result(policy, request, int(clock()))
    return request
