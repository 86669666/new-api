"""Formal evidence reuse for PR #283 organization task file sets."""
from hashlib import sha256
import io
import json
import re
import urllib.request
import zipfile


PR = 283
HEAD = '60a959d6af4e89cd158460340e19c75eada39406'
TREE = 'fbfbd9b0a7affc1416c7109a0532669ab265f1cf'
BASE = '49a498ebb5ddf72e8f5ca200b261876baf99d845'
BRANCH = 'codex/issue8-large-multi-artifacts'
CONTROL_REF = 'refs/heads/codex/formal-quality-r34'
REFERENCE_SCHEMA = 'box-formal-organization-task-fileset-delta-ref/v33'
TERMINAL_SCHEMA = 'box-quality-terminal/v33'
SCOPE = 'organization-task-fileset'
C1 = 135232975120
PR282_C2 = 141392437788
PR282_PROOF = '417d055f29761d110701fb6847e87755036864531a7000e87bf7072359a999cb'
PR282_A = 46276781355
PR282_B = 46277189249
PR282_NATIVE_JOB = 141393045788
R32 = 'fc86438ebfe5874d2a020dff4778b7cfc05637a2'
HOSTED = {'attempt': 1, 'run_id': 46279998151, 'workflow_blob': 'c123990e4a8c9fd981b721455a8edbc65b62dfc5'}
NATIVE_MERGE = '634aaf1cd9f7b0e5f769633119ad4489199fcecd'
BASELINE = {'pull_number': 282, 'candidate_sha': '2f07c578d9e3e907a452c0bbabd960d562a628d9', 'candidate_tree': 'a61d8cb2eb91b967c98d2e06929d60ccd5e85ebb', 'merge_commit': '49a498ebb5ddf72e8f5ca200b261876baf99d845', 'terminal_check_id': 141392437788, 'native_run': 46243400464, 'native_attempt': 2, 'native_job': 141393045788}
MANIFEST = 'fbcded300e61128fe974cdb04b531f6a8a0b5f88cb0194816fec34656c4bc504'
ARCHIVE = {'commit': '36cd8087f1d7c2e1a54c7ba6ec9cffe44d755589', 'path': 'preparation/pr283-60a959d6-reviewed-evidence.zip', 'bytes': 15873, 'sha256': '67b3d8a2f662ffc4f227955cb6cd32241db3ad4e0bc7ed7c72231a6e15ea2d82'}
BLOBS = {'controller/organization_access.go': '01aa89f933305d37247c92c501791aa02723b1ea', 'model/main.go': '54e6a25769ac415704c2ff55342930f36ce827b1', 'model/organization_access.go': 'fe4d1cfb7016e63ba0a94392d83551734749027a', 'model/organization_task_charge.go': '516047bdbe5c2e1fd37e071553963756cf42f547', 'model/organization_task_file.go': '1c25b6814a50b4e38e144ea5fe00f29bae3e8d2a', 'model/task.go': 'd8d3f56f2790277c2a7d0c34a6fe80e17022c7c0', 'router/organization_wallet_task_test.go': '1d7d94ac55dc719bc534531b3bec3c1061d087bd', 'service/organization_wallet_task.go': '2f4054af7396a26cab834ee735f41d35024ea41a'}
MEMBERS = {'build-final.log': '3eb8133571ae56bd541707954c85a461f44e547e66b6383e1d29a28558d36198', 'build.log': 'c950970a8b4b9d4e30130020e5224c7c4350d242432f74fb2f18b395220580b0', 'candidate-files.sha256': '32deda226cc6ea3b9e8b9d72404ffe92e5afe1b47010d59c28afea6507c5749f', 'candidate.patch': 'dbe7d10c7f57a6636c03a5c6628bca30dd31237a519b32a8733c27cf17b96ca7', 'receipt.json': 'ba5870e3ec32497d7470f68cf4aefbe02b95a3f03de2fea21371be9947e51225', 'test-final.log': 'dcb5262d31174664be698b2f33f5a0fd85cd2335a7ec0f4160d0bf9d6f16d3df', 'test.log': '7a26fface7e7f92628b7feec1e9b50ee598fd16f32b2f6f1c78dfff0b123028c'}
FILES = tuple(BLOBS)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False, ensure_ascii=True).encode('ascii')


def descriptor():
    return ARCHIVE.copy()


def consumer_intent(artifact, control, nonce):
    if (canonical(artifact) != canonical(ARCHIVE) or not re.fullmatch('[a-f0-9]{40}', control) or
            control == R32 or not re.fullmatch('[a-f0-9]{32}', nonce)):
        raise ValueError('invalid organization task file set delta selection')
    bound = {'artifact': artifact, 'baseline': BASELINE, 'tree': TREE, 'head': HEAD,
             'hosted': HOSTED, 'control': control, 'nonce': nonce}
    return sha256(canonical(bound)).hexdigest()


def make_reference(artifact, control, consumer_run, opened, nonce):
    consumer_intent(artifact, control, nonce)
    if type(consumer_run) is not int or consumer_run <= 0 or type(opened) is not int or opened <= 0:
        raise ValueError('invalid organization task file set delta approval times')
    identity = {'repository': '86669666/new-api', 'repository_id': 1423238398, 'head_repository_id': 1423238398,
                'pull_number': PR, 'base_sha': BASE, 'candidate_sha': HEAD, 'candidate_tree': TREE,
                'consumer_sha': control, 'release_not_before': opened, 'release_expires_at': opened + 1800}
    return {'schema': REFERENCE_SCHEMA, 'artifact': artifact, 'identity': identity, 'consumer_run': consumer_run, 'nonce': nonce}


def validate_reference(reference, now):
    identity = reference['identity']
    expected = make_reference(reference['artifact'], identity['consumer_sha'], reference['consumer_run'],
                              identity['release_not_before'], reference['nonce'])
    if canonical(reference) != canonical(expected) or type(now) is not int or not (
            identity['release_not_before'] <= now <= identity['release_expires_at']):
        raise ValueError('invalid or expired organization task file set delta reference')


def validate_package(policy, raw):
    require = policy.require
    decode = policy.consumer.evidence.decode
    require(type(raw) is bytes and len(raw) == ARCHIVE['bytes'] and sha256(raw).hexdigest() == ARCHIVE['sha256'],
            'wrong immutable organization task file set archive')
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        require(sorted(archive.namelist()) == sorted((*MEMBERS, 'manifest.json')),
                'incorrect organization task file set inventory')
        manifest = archive.read('manifest.json')
        require(sha256(manifest).hexdigest() == MANIFEST and
                {name: sha256(archive.read(name)).hexdigest() for name in MEMBERS} == MEMBERS,
                'unreviewed organization task file set member')
        require(decode(manifest) == MEMBERS, 'wrong reviewed evidence inventory')
        receipt = decode(archive.read('receipt.json'))
        require(receipt == {'base': '49a498ebb5ddf72e8f5ca200b261876baf99d845', 'baseline': {'check_id': 141392437788, 'check_sha256': '417d055f29761d110701fb6847e87755036864531a7000e87bf7072359a999cb', 'previous_merge': {'candidate': '2f07c578d9e3e907a452c0bbabd960d562a628d9', 'ci_attempt': 2, 'ci_run': 46243400464, 'consumer_run': 46276781355, 'main': '49a498ebb5ddf72e8f5ca200b261876baf99d845', 'merge_commit': '49a498ebb5ddf72e8f5ca200b261876baf99d845', 'merged': True, 'native_gate': 141393045788, 'pr': 282, 'source_ref': 'refs/heads/codex/issue8-artifacts-reserved-cleanup', 'terminal_check_id': 141392437788, 'terminal_run': 46277189249}}, 'blobs': {'controller/organization_access.go': '01aa89f933305d37247c92c501791aa02723b1ea', 'model/main.go': '54e6a25769ac415704c2ff55342930f36ce827b1', 'model/organization_access.go': 'fe4d1cfb7016e63ba0a94392d83551734749027a', 'model/organization_task_charge.go': '516047bdbe5c2e1fd37e071553963756cf42f547', 'model/organization_task_file.go': '1c25b6814a50b4e38e144ea5fe00f29bae3e8d2a', 'model/task.go': 'd8d3f56f2790277c2a7d0c34a6fe80e17022c7c0', 'router/organization_wallet_task_test.go': '1d7d94ac55dc719bc534531b3bec3c1061d087bd', 'service/organization_wallet_task.go': '2f4054af7396a26cab834ee735f41d35024ea41a'}, 'databases': ['SQLite 3.50.4', 'PostgreSQL 15.20', 'MySQL 8.0.46'], 'focused_cases_each': 5, 'head': '60a959d6af4e89cd158460340e19c75eada39406', 'hosted': {'attempt': 1, 'foundation_job_ids': [141399773544, 141399809866, 141399809868, 141399809879], 'premerge_commit': '634aaf1cd9f7b0e5f769633119ad4489199fcecd', 'run': 46279998151, 'workflow_blob': 'c123990e4a8c9fd981b721455a8edbc65b62dfc5'}, 'migration_configurations': 6, 'migration_release': 'v1.0.0-rc.52', 'nine_layers_reexecuted': False, 'pr': 283, 'review': {'base': '49a498ebb5ddf72e8f5ca200b261876baf99d845', 'candidate_tree': 'fbfbd9b0a7affc1416c7109a0532669ab265f1cf', 'files': {'candidate-final.patch': 'dbe7d10c7f57a6636c03a5c6628bca30dd31237a519b32a8733c27cf17b96ca7', 'test-final.log': 'dcb5262d31174664be698b2f33f5a0fd85cd2335a7ec0f4160d0bf9d6f16d3df', 'test.log': '7a26fface7e7f92628b7feec1e9b50ee598fd16f32b2f6f1c78dfff0b123028c'}, 'reviewer': 'hydra_review', 'scope': 'organization artifact sets in German isolated three-DB fixtures and fresh/release schema', 'verdict': 'ACCEPT_SCOPED'}, 'starts_each': 2, 'subject_paths': ['controller/organization_access.go', 'model/main.go', 'model/organization_access.go', 'model/organization_task_charge.go', 'model/organization_task_file.go', 'model/task.go', 'router/organization_wallet_task_test.go', 'service/organization_wallet_task.go'], 'tree': 'fbfbd9b0a7affc1416c7109a0532669ab265f1cf'}, 'wrong reviewed candidate receipt')
        require((receipt['pr'], receipt['head'], receipt['base'], receipt['tree']) == (PR, HEAD, BASE, TREE) and
                receipt['subject_paths'] == list(FILES) and receipt['blobs'] == BLOBS and
                receipt['review']['files']['candidate-final.patch'] == MEMBERS['candidate.patch'] and
                receipt['review']['files']['test.log'] == MEMBERS['test.log'] and
                receipt['review']['files']['test-final.log'] == MEMBERS['test-final.log'],
                'receipt does not bind the reviewed organization task file set')



def current_subject(policy, reader, identity):
    base = reader.repository()
    pr = reader.pull(PR)
    repo_id = identity['repository_id']
    policy.require(base['id'] == repo_id and base['full_name'] == policy.REPOSITORY and
                   pr['number'] == PR and pr['state'] == 'open' and pr['merged'] is False and pr['draft'] is False and pr['changed_files'] == len(FILES) and
                   pr['head']['repo']['id'] == pr['base']['repo']['id'] == repo_id and
                   pr['head']['repo']['full_name'] == pr['base']['repo']['full_name'] == policy.REPOSITORY and
                   pr['head']['sha'] == HEAD and pr['head']['ref'] == BRANCH and
                   pr['base']['sha'] == BASE and pr['base']['ref'] == 'main', 'current organization task file set PR subject changed')
    commit = reader.commit(HEAD)
    policy.require(commit['sha'] == HEAD and commit['tree']['sha'] == TREE and
                   [row['sha'] for row in commit['parents']] == [BASE], 'wrong organization task file set candidate tree or parents')
    policy.verify_hosted_jobs(reader, HOSTED, identity)


def historical_baseline(policy, reader, fetch=None):
    previous = policy.organization_task_delivery_delta
    evidence = policy.consumer.evidence
    older = previous.historical_baseline(policy, reader, fetch)
    check = reader.check(PR282_C2)
    proof = evidence.decode(check['output']['text'])
    policy.require(check['id'] == PR282_C2 and policy.consumer.digest(proof) == PR282_PROOF and
                   (proof['candidate_sha'], proof['candidate_tree'], proof['consumer_run'], proof['terminal_run']) ==
                   (BASELINE['candidate_sha'], BASELINE['candidate_tree'], PR282_A, PR282_B),
                   'wrong signed PR282 baseline')
    signed = evidence.github_time(check, 'completed_at')
    policy.validate_gate(check, proof, completed=True)
    ref = proof['artifact']
    previous.validate_reference(ref, signed)
    policy.require(ref['identity']['consumer_sha'] == R32 and
                   policy.consumer.canonical(proof) == policy.consumer.canonical(previous.result(ref, PR282_B, older)),
                   'signed PR282 evidence differs from reviewed contract')
    done = previous.verify_approvals(policy, reader, ref, PR282_B, signed)
    policy.require(done <= evidence.github_time(check, 'started_at'), 'PR282 signature predates its reviews')
    prior_run = reader.run(previous.HOSTED['run_id'], previous.HOSTED['attempt'])
    repo_id = ref['identity']['repository_id']
    policy.require(prior_run['id'] == previous.HOSTED['run_id'] and
                   prior_run['run_attempt'] == previous.HOSTED['attempt'] and
                   prior_run['workflow_id'] == policy.CI_WORKFLOW_ID and prior_run['path'] == '.github/workflows/ci.yml' and
                   prior_run['event'] == 'pull_request' and prior_run['head_sha'] == previous.HEAD and
                   prior_run['repository']['id'] == prior_run['head_repository']['id'] == repo_id and
                   reader.hosted_workflow_blob(previous.HEAD) == previous.HOSTED['workflow_blob'],
                   'historical PR282 hosted run or workflow blob changed')
    policy.verify_hosted_job_steps(reader, previous.HOSTED, previous.HEAD)
    if fetch is not None:
        previous.validate_package(policy, fetch(ref['artifact']['commit']))
    pr = reader.pull(282)
    merged = reader.commit(BASE)
    policy.require(pr['number'] == 282 and pr['state'] == 'closed' and pr['merged'] is True and
                   pr['merge_commit_sha'] == BASE and pr['head']['sha'] == BASELINE['candidate_sha'] and
                   pr['base']['ref'] == 'main' and pr['base']['repo']['id'] == repo_id and
                   merged['sha'] == BASE and merged['tree']['sha'] == BASELINE['candidate_tree'] and
                   [row['sha'] for row in merged['parents']] == [previous.BASE, previous.HEAD], 'wrong historical PR282 merge')
    run = reader.run(BASELINE['native_run'], BASELINE['native_attempt'])
    policy.require(run['id'] == BASELINE['native_run'] and run['run_attempt'] == BASELINE['native_attempt'] and
                   run['head_sha'] == BASELINE['candidate_sha'] and
                   run['repository']['id'] == run['head_repository']['id'] == repo_id and
                   run['path'] == '.github/workflows/ci.yml' and run['event'] == 'pull_request' and
                   run['workflow_id'] == policy.CI_WORKFLOW_ID and
                   run['status'] == 'completed' and run['conclusion'] == 'success', 'historical PR282 native gate did not pass')
    gate = policy.successful_job(reader.jobs(BASELINE['native_run'], BASELINE['native_attempt']), policy.GATE, BASELINE['candidate_sha'],
                                 ('Verify hosted jobs and authenticated exact-candidate quality',))
    policy.require(gate['id'] == PR282_NATIVE_JOB and gate['run_id'] == BASELINE['native_run'] and gate['run_attempt'] == BASELINE['native_attempt'] and
                   signed <= evidence.github_time(gate, 'started_at') <= evidence.github_time(gate, 'completed_at') <=
                   evidence.github_time(pr, 'merged_at') <= ref['identity']['release_expires_at'],
                   'PR282 native green and merge outside historical publication')
    return proof


def verify_approvals(policy, reader, reference, terminal_run, now, *, active=False):
    binding = reference['identity']
    consumer_run = reference['consumer_run']
    nonce = reference['nonce']
    title = 'Formal delta ' + consumer_intent(reference['artifact'], binding['consumer_sha'], nonce)
    done = policy.verify_reviewed_dispatch(reader, consumer_run, binding, policy.CONSUMER_JOB,
        active=terminal_run is None and active, title=title, now=now, exact_start=binding['release_not_before'],
        control_ref=CONTROL_REF)
    if terminal_run is not None:
        policy.require(type(terminal_run) is int and terminal_run != consumer_run, 'separate organization task file set terminal required')
        title = policy.terminal_run_title(reference, C1, consumer_run, HOSTED, ARCHIVE['sha256'])
        return policy.verify_reviewed_dispatch(reader, terminal_run, binding, policy.TERMINAL_JOB, active=active,
            title=title, now=now, after=done, control_ref=CONTROL_REF)


def result(reference, terminal_run, proof):
    identity = reference['identity']
    return {'schema': TERMINAL_SCHEMA, 'name': 'Box formal quality result', 'artifact': reference,
            'quality_sha256': ARCHIVE['sha256'], 'candidate_sha': HEAD, 'candidate_tree': TREE,
            'repository': identity['repository'], 'repository_id': identity['repository_id'], 'baseline': BASELINE,
            'scope': SCOPE, 'check_run_id': C1, 'receipt_sha256': proof['receipt_sha256'],
            'consumer_run': reference['consumer_run'], 'terminal_run': terminal_run, 'hosted': HOSTED,
            'expires_at': identity['release_expires_at'], 'release_not_before': identity['release_not_before'],
            'release_expires_at': identity['release_expires_at'], 'admission_id': 'pr283-organization-task-fileset-' + HEAD,
            'invocation': consumer_intent(reference['artifact'], identity['consumer_sha'], reference['nonce'])}


def verify(policy, reference, reader, fetch, terminal_run, now, *, active=False, staged_at=None):
    policy.reader_stage('fileset_admission')
    validate_reference(reference, now)
    policy.require(callable(fetch) and (active or terminal_run is not None), 'both reviewed organization task file set jobs required')
    policy.reader_stage('fileset_approvals')
    done = verify_approvals(policy, reader, reference, terminal_run, now, active=active)
    if staged_at is not None:
        policy.require(done is not None and done <= staged_at <= now, 'organization task file set result staged before terminal completion')
    def fetch_historical_archive(commit):
        policy.reader_stage('fileset_historical_archive_fetch')
        raw = fetch(commit)
        policy.reader_stage('fileset_history')
        return raw

    policy.reader_stage('fileset_history')
    proof = historical_baseline(policy, reader, fetch_historical_archive)
    policy.reader_stage('fileset_candidate_archive_fetch')
    raw = fetch(ARCHIVE['commit'])
    policy.reader_stage('fileset_candidate_archive_validate')
    validate_package(policy, raw)
    policy.reader_stage('fileset_current_subject')
    current_subject(policy, reader, reference['identity'])
    policy.reader_stage('fileset_result')
    request = result(reference, terminal_run, proof)
    if terminal_run is None:
        request['schema'] = 'box-quality-organization-task-fileset-consumer/v33'
    return request


def prescreen(policy, artifact, reader, fetch):
    policy.require(canonical(artifact) == canonical(ARCHIVE) and callable(fetch), 'wrong organization task file set preflight artifact')
    current_subject(policy, reader, {'repository_id': 1423238398, 'head_repository_id': 1423238398, 'pull_number': PR,
                                    'base_sha': BASE, 'candidate_sha': HEAD})
    historical_baseline(policy, reader, fetch)
    validate_package(policy, fetch(ARCHIVE['commit']))
    return {'candidate_sha': HEAD, 'candidate_tree': TREE, 'baseline': BASELINE, 'hosted': HOSTED, 'artifact': artifact}


def private_fetch(policy, token):
    old_fetch = policy.organization_task_delivery_delta.private_fetch(policy, token)
    evidence = policy.consumer.evidence

    def fetch(commit):
        if commit != ARCHIVE['commit']:
            return old_fetch(commit)
        path = '/repos/' + evidence.EVIDENCE_REPOSITORY
        repo = policy.consumer.api(path, token)
        policy.require(repo['id'] == evidence.EVIDENCE_REPOSITORY_ID and
                       repo['full_name'] == evidence.EVIDENCE_REPOSITORY and repo['private'] is True,
                       'wrong private organization task file set evidence repository')
        request = urllib.request.Request('https://api.github.com' + path + '/contents/' + ARCHIVE['path'] + '?ref=' + commit,
            method='GET', headers={'Authorization': 'Bearer ' + token, 'Accept': 'application/vnd.github.raw+json',
                                   'X-GitHub-Api-Version': '2022-11-28'})
        with urllib.request.build_opener(policy.consumer.NoRedirect).open(request, timeout=30) as response:
            return response.read(ARCHIVE['bytes'] + 1)
    return fetch


def verify_dispatch(policy, environment, *, terminal, clock):
    policy.reader_stage('fileset_dispatch_context')
    evidence = policy.consumer.evidence
    trusted = environment['BOX_FORMAL_CONSUMER_SHA']
    policy.require(environment['GITHUB_EVENT_NAME'] == 'workflow_dispatch' and environment['GITHUB_REF'] == CONTROL_REF and
                   environment['GITHUB_REPOSITORY'] == policy.REPOSITORY and environment['GITHUB_REPOSITORY_ID'] == '1423238398' and
                   environment['GITHUB_WORKFLOW_REF'] == policy.REPOSITORY + '/' + evidence.WORKFLOW_PATH + '@' + CONTROL_REF and
                   environment['GITHUB_RUN_ATTEMPT'] == '1' and environment['GITHUB_ACTOR_ID'] == str(evidence.TRIGGER_ID) and
                   environment['GITHUB_SHA'] == environment['GITHUB_WORKFLOW_SHA'] == trusted, 'wrong native organization task file set dispatch')
    reference = evidence.decode(environment['BOX_FORMAL_ADMISSION'])
    run = int(environment['GITHUB_RUN_ID'])
    validate_reference(reference, int(clock()))
    policy.require(trusted == reference['identity']['consumer_sha'] and (run != reference['consumer_run']) == terminal,
                   'wrong protected organization task file set run')
    if terminal:
        for field, key in [('BOX_FORMAL_HOSTED_RUN_ID', 'run_id'), ('BOX_FORMAL_HOSTED_RUN_ATTEMPT', 'attempt'),
                           ('BOX_FORMAL_HOSTED_CI_BLOB', 'workflow_blob')]:
            policy.require(environment[field] == str(HOSTED[key]), 'wrong organization task file set hosted run pin')
    token = environment['BOX_FORMAL_EVIDENCE_TOKEN']
    policy.require(token and token != environment['GITHUB_TOKEN'], 'dedicated private evidence reader required')
    checked = verify(policy, reference, policy.GitHubReader(environment['GITHUB_TOKEN']), private_fetch(policy, token),
                     run if terminal else None, int(clock()), active=True)
    policy.reader_stage('fileset_final_window')
    validate_reference(reference, int(clock()))
    return checked


def native_event_with_verified_base(policy, event, environment, reader):
    pull = event['pull_request']
    if pull['base']['sha'] == BASE:
        return event

    # A rerun can carry a stale base in its event payload. The exact merge
    # commit from the original hosted run binds both inputs and the tested tree.
    attempt = environment.get('GITHUB_RUN_ATTEMPT', '')
    policy.require(re.fullmatch('[1-9][0-9]?', attempt) is not None and int(attempt) > 1 and
                   environment.get('GITHUB_SHA') == NATIVE_MERGE and
                   environment['GITHUB_RUN_ID'] == str(HOSTED['run_id']),
                   'wrong native rerun merge identity')
    merge = reader.commit(NATIVE_MERGE)
    policy.require(merge['sha'] == NATIVE_MERGE and merge['tree']['sha'] == TREE and
                   [parent['sha'] for parent in merge['parents']] == [BASE, HEAD],
                   'wrong native rerun merge parents or tree')
    return dict(event, pull_request=dict(pull, base=dict(pull['base'], sha=BASE)))


def verify_public(policy, environment, reader, *, clock):
    policy.reader_stage('r33_native_event')
    event = policy.ci_premerge_event(environment)
    policy.require(environment['GITHUB_EVENT_NAME'] == 'pull_request' and environment['GITHUB_RUN_ID'] == str(HOSTED['run_id'])
                   and event['number'] == PR and event['pull_request']['head']['sha'] == HEAD, 'wrong native organization task file set gate')
    policy.reader_stage('r33_c2_lookup')
    check = reader.formal_quality_check(HEAD)
    policy.reader_stage('r33_c2_decode')
    request = policy.consumer.evidence.decode(check['output']['text'])
    now = int(clock())
    reference = request['artifact']
    policy.reader_stage('r33_window')
    validate_reference(reference, now)
    policy.reader_stage('r33_native_merge_anchor')
    event = native_event_with_verified_base(policy, event, environment, reader)
    policy.reader_stage('r33_ci_binding')
    policy.validate_ci_evidence_reference(event, environment, reference['identity'])
    policy.reader_stage('r33_c2_authenticity')
    policy.validate_gate(check, request, completed=True)
    policy.reader_stage('r33_history')
    proof = historical_baseline(policy, reader)
    policy.reader_stage('r33_receipt_binding')
    terminal = request['terminal_run']
    policy.require(type(terminal) is int and check['id'] not in (C1, PR282_C2) and
                   policy.consumer.canonical(request) == policy.consumer.canonical(result(reference, terminal, proof)),
                   'organization task file set result differs from exact scope and subjects')
    policy.reader_stage('r33_approvals')
    done = verify_approvals(policy, reader, reference, terminal, now)
    policy.reader_stage('r33_publication_order')
    evidence = policy.consumer.evidence
    evidence.check_times(check, reference['identity'], now)
    policy.require(done <= evidence.github_time(check, 'started_at'), 'organization task file set signature predates second approval')
    policy.reader_stage('r33_current_candidate')
    current_subject(policy, reader, reference['identity'])
    policy.reader_stage('r33_premerge_readback')
    policy._resolve_ci_candidate(event, environment, reader)
    policy.reader_stage('r33_final_window')
    validate_reference(reference, int(clock()))
    return request
