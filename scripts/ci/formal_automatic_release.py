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


def approved_ci_transition(policy, admission):
    # Keep this exact historical binding for signed v37 replay. Only PR 336
    # changed the frontend timeout, from 10 to 20 min (issue 338).
    if admission['control_ref'] == 'refs/heads/codex/formal-quality-auto-v37':
        binding = {key: admission[key] for key in ('anchor', 'subject', 'hosted')}
        return policy.consumer.digest(binding) == '6e922280823bf954cc048df055af9e069869886ac47f979611d8ac9c279a5b0f'
    if admission['control_ref'] == 'refs/heads/codex/formal-quality-auto-v38':
        binding = {key: admission[key] for key in ('anchor', 'subject', 'hosted')}
        return (admission['hosted']['workflow_blob'] == admission['anchor']['hosted']['workflow_blob'] and
                policy.consumer.digest(binding) == '544390e63a635da5c034d7c2820dd3f654c47aa373475f4f649526fe8405977f')
    return admission['hosted']['workflow_blob'] == admission['anchor']['hosted']['workflow_blob']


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
            approved_ci_transition(policy, admission),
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


def verify_anchor(policy, reader, anchor):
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
    require(gate['id'] == anchor['native_job'] and gate['run_id'] == run_id and gate['run_attempt'] == attempt and
            signed <= evidence.github_time(gate, 'started_at') <= evidence.github_time(gate, 'completed_at') <=
            evidence.github_time(pr, 'merged_at') <= identity['release_expires_at'], 'wrong baseline gate timeline')


def read_main(policy, reader, sha):
    tip = policy.consumer.api('/repos/' + policy.REPOSITORY + '/git/ref/heads/main', reader._token)
    policy.require(tip['ref'] == 'refs/heads/main' and tip['object']['type'] == 'commit' and
                   tip['object']['sha'] == sha, 'main moved')


def unique_run(policy, reader, active, control, run_id):
    query = urllib.parse.urlencode(dict(branch=active['control_ref'].removeprefix('refs/heads/'),per_page=100))
    path = f'/repos/{policy.REPOSITORY}/actions/workflows/{policy.FORMAL_WORKFLOW_ID}/runs?{query}'
    runs = policy.consumer.api(path, reader._token)
    matches = [run['id'] for run in runs['workflow_runs'] if
               run['display_title'] == run_title(policy, active, control)]
    policy.require(runs['total_count'] == len(runs['workflow_runs']) and matches == [run_id],
                   'duplicate or missing workflow intent')


def verify_chain(policy, reader, pr, subject):
    parent = subject['base_sha']
    if subject['pull_number'] == 340:
        policy.require(policy.REPOSITORY == '86669666/new-api' and subject == {
            'pull_number': 340, 'changed_files': 22,
            'base_sha': '2f6968249ed02b7a30ad73949b159dc0daefb6b8',
            'candidate_sha': 'd25469c13d751a5b85ee218a64fa186cf10ed65a',
            'candidate_tree': 'c1113cd5e7df629dabc2e95be1da042403acfc4c',
            'premerge_sha': '5be2e9f202775f3d5bac3f4d0392c8f904d2bbf4',
        }, 'wrong PR 340 subject')
        chain = (
            ('ccd39178cf74917970f3dcc3311622bf18d11782', 'd4a9b8f836d209853a5eb43dd30d031d5ae1dc05'),
            ('3274d6b1cf3e6577681544eaf49ca9bf9d3d901a', 'f22aa088c438a3fca6ba97f591768eca52673e43'),
            (subject['candidate_sha'], subject['candidate_tree']),
        )
    else:
        chain = ((subject['candidate_sha'], subject['candidate_tree']),)
    policy.require(pr['commits'] == len(chain), 'unexpected commit count')
    for sha, tree in chain:
        commit = reader.commit(sha)
        policy.require(commit['sha'] == sha and commit['tree']['sha'] == tree and
                       [row['sha'] for row in commit['parents']] == [parent], 'wrong reviewed commit chain')
        parent = sha
    policy.require(parent == subject['candidate_sha'], 'wrong reviewed head')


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
    read_main(policy, reader, identity['base_sha'])
    verify_chain(policy, reader, pr, subject)
    merge = reader.commit(subject['premerge_sha'])
    policy.require(pr['merge_commit_sha'] == subject['premerge_sha'] and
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
    policy.require(ref == 'refs/heads/codex/formal-quality-auto-v38' and admission['mode'] == 'release',
                   'wrong single-use release ref')
    unique_run(policy, reader, admission, control, run_id)
    read_main(policy, reader, admission['subject']['base_sha'])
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
    policy.require(environment['GITHUB_EVENT_NAME'] == 'workflow_dispatch' and
                   environment['GITHUB_REPOSITORY'] == policy.REPOSITORY and
                   environment['GITHUB_REPOSITORY_ID'] == '1423238398' and
                   environment['GITHUB_WORKFLOW_REF'] == policy.REPOSITORY + '/' +
                   policy.consumer.evidence.WORKFLOW_PATH + '@' + ref and
                   environment['GITHUB_SHA'] == environment['GITHUB_WORKFLOW_SHA'] == control and
                   environment['GITHUB_RUN_ATTEMPT'] == '1' and
                   environment['GITHUB_ACTOR_ID'] == str(policy.consumer.evidence.TRIGGER_ID) and
                   environment['BOX_AUTOMATIC_INTENT'] == intent(policy, admission, control),
                   'wrong native automatic workflow dispatch')
    validate_admission(policy, admission, release=admission['mode'] == 'release')
    reader = policy.GitHubReader(environment['GITHUB_TOKEN'])
    run_id = int(environment['GITHUB_RUN_ID'])
    policy.reader_stage('automatic_run')
    verify_run(policy, reader, admission, run_id, control, ref, int(clock()), state=state)
    if state == 'evidence':
        policy.reader_stage('automatic_private_archive')
        token = environment['BOX_FORMAL_EVIDENCE_TOKEN']
        policy.require(token and token != environment['GITHUB_TOKEN'], 'dedicated private evidence reader required')
        verify_private(policy, admission, lambda descriptor: fetch_archive(policy, descriptor, token))
        policy.reader_stage('automatic_reference_anchor')
        verify_anchor(policy, reader, admission['anchor'])
    elif admission['mode'] == 'shadow':
        policy.reader_stage('automatic_reference_anchor')
        verify_anchor(policy, reader, admission['anchor'])
    else:
        policy.reader_stage('automatic_subject')
        verify_subject(policy, reader, admission)
    policy.reader_stage('automatic_final_readback')
    verify_run(policy, reader, admission, run_id, control, ref, int(clock()), state=state)
    return {'mode': admission['mode'], 'phase': state, 'run_id': run_id}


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
    verify_anchor(policy, reader, admission['anchor'])
    verify_subject(policy, reader, admission)
    opened, done = verify_run(policy, reader, admission, run_id, control, ref, int(clock()), state='completed')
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
    policy.require(pull['base']['sha'] == identity['base_sha'], 'automatic native run base changed')
    policy.validate_ci_evidence_reference(event, environment, identity)
    policy.validate_gate(check, request, completed=True)
    checks = reader.formal_quality_checks(identity['candidate_sha'], all_results=True)
    policy.require(len(checks) == 1 and policy.consumer.canonical(checks[0]) == policy.consumer.canonical(check),
                   'automated native reader did not find exactly one signed result')
    verify_anchor(policy, reader, admission['anchor'])
    verify_subject(policy, reader, admission)
    policy._resolve_ci_candidate(event, environment, reader)
    now = int(clock())
    opened, done = verify_run(policy, reader, admission, artifact['run_id'], identity['consumer_sha'],
                              artifact['control_ref'], now, state='completed')
    evidence = policy.consumer.evidence
    evidence.check_times(check, identity, now)
    policy.require(opened == identity['release_not_before'] and
                   done <= evidence.github_time(check, 'started_at'), 'automated signature predates evidence')
    validate_result(policy, request, int(clock()))
    return request
