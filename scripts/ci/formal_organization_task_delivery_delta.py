"""Formal evidence reuse for PR #282 organization artifact delivery and unsent cleanup."""
from hashlib import sha256
import io
import json
import re
import urllib.request
import zipfile


PR = 282
HEAD = '2f07c578d9e3e907a452c0bbabd960d562a628d9'
TREE = 'a61d8cb2eb91b967c98d2e06929d60ccd5e85ebb'
BASE = '9fd843d2fd5fcb82b0a9c90b88629175e06fc68f'
BRANCH = 'codex/issue8-artifacts-reserved-cleanup'
CONTROL_REF = 'refs/heads/codex/formal-quality-r32'
REFERENCE_SCHEMA = 'box-formal-organization-task-delivery-delta-ref/v32'
TERMINAL_SCHEMA = 'box-quality-terminal/v32'
SCOPE = 'organization-task-delivery'
C1 = 135232975120
PR281_C2 = 141137056037
PR281_PROOF = '1ea54632c7f7c9996bef59d75b88126a6e41c17166b2977a3e4f38dc28114bd3'
PR281_A = 46194764670
PR281_B = 46195497410
PR281_NATIVE_JOB = 141137425198
R31 = 'f8e297bba3dcd1c01810148d990d06efa66e23c7'
HOSTED = {'attempt': 1, 'run_id': 46243400464, 'workflow_blob': 'c123990e4a8c9fd981b721455a8edbc65b62dfc5'}
NATIVE_MERGE = '267b4f4cb022f9d8dfcacea067f8cedb99f33d70'
BASELINE = {'pull_number': 281, 'candidate_sha': '4858b77866ad69bc0103512d350b14a8d0e77045', 'candidate_tree': '9dac3e1d0444f16ef11dd7525ac1088280b4e313', 'merge_commit': '9fd843d2fd5fcb82b0a9c90b88629175e06fc68f', 'terminal_check_id': 141137056037, 'native_run': 46139149669, 'native_attempt': 2, 'native_job': 141137425198}
MANIFEST = 'ed7691a7af8331339edb7e0544218200a660861a95d4f3199aafa4a71c821b05'
ARCHIVE = {'commit': 'ea4d8a4d704eeb6dc9616c4a61a83a1b65940f90', 'path': 'preparation/pr282-2f07c578-reviewed-evidence.zip', 'bytes': 15951, 'sha256': 'f687ef39fd2f0f4388ea2f64bd8e9aa78d92a338989034cc61f44fc1f9536120'}
BLOBS = {'controller/organization_access.go': '58512f6674745972c49a520ca5f8396e04b05be7', 'model/organization_access.go': 'eb741dab49f567326c50d255d56e3c0a29c9dbf3', 'model/organization_task_charge.go': '1da85acb8a0cb2ec6d1c4e2e626b23439b56ae20', 'model/task.go': '27ccda8da41d8bc7aea79f643730d74f6ed7875d', 'router/organization_wallet_task_test.go': '16f8a0b9598d11f76e43af5ca389558cfd226607', 'service/legacy_media_read.go': '772460aad45d7c09d4a9c9c949f11b6624da4488', 'service/organization_wallet_task.go': '52bf1ec634d5cbbb745deafe73b494fcfd3d7adf'}
MEMBERS = {'build-race.log': '25df019e5197d794bf42fd467e563c57ef4778ccbfa47669a4e0c6ca294794ce', 'build.log': '57e477cc25dfa6b8f7032c944da3d1c6c6013fca1104a80d8d23a0b36162e16d', 'candidate-files.sha256': '17d875d8f8cd192efd54b72fb14fd270c3385bb11a92a761150e8fa67062e2b6', 'candidate.patch': 'fa8e47c95f23ce5d15292735b5ec05c3a6a6a25c99769af4f40efab0da09df0c', 'receipt.json': '904186f14eea9f5836bf39264c91c095ecbf0e855d2b00fa573bbecc850d2065', 'test-race.log': 'ef245dd1dceb80116ae69c4ba574ecb8f3312ef4139ecbc6d0ec93b890252f06', 'test.log': 'aedb09ef8af35bb1805cbe239b12cf6fcbe467f47592b5694f7f23d9d0fddacb'}
FILES = tuple(BLOBS)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False, ensure_ascii=True).encode('ascii')


def descriptor():
    return ARCHIVE.copy()


def consumer_intent(artifact, control, nonce):
    if (canonical(artifact) != canonical(ARCHIVE) or not re.fullmatch('[a-f0-9]{40}', control) or
            control == R31 or not re.fullmatch('[a-f0-9]{32}', nonce)):
        raise ValueError('invalid organization task delivery delta selection')
    bound = {'artifact': artifact, 'baseline': BASELINE, 'tree': TREE, 'head': HEAD,
             'hosted': HOSTED, 'control': control, 'nonce': nonce}
    return sha256(canonical(bound)).hexdigest()


def make_reference(artifact, control, consumer_run, opened, nonce):
    consumer_intent(artifact, control, nonce)
    if type(consumer_run) is not int or consumer_run <= 0 or type(opened) is not int or opened <= 0:
        raise ValueError('invalid organization task delivery delta approval times')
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
        raise ValueError('invalid or expired organization task delivery delta reference')


def validate_package(policy, raw):
    require = policy.require
    decode = policy.consumer.evidence.decode
    require(type(raw) is bytes and len(raw) == ARCHIVE['bytes'] and sha256(raw).hexdigest() == ARCHIVE['sha256'],
            'wrong immutable organization task delivery archive')
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        require(sorted(archive.namelist()) == sorted((*MEMBERS, 'manifest.json')),
                'incorrect organization task delivery inventory')
        manifest = archive.read('manifest.json')
        require(sha256(manifest).hexdigest() == MANIFEST and
                {name: sha256(archive.read(name)).hexdigest() for name in MEMBERS} == MEMBERS,
                'unreviewed organization task delivery member')
        require(decode(manifest) == MEMBERS, 'wrong reviewed evidence inventory')
        receipt = decode(archive.read('receipt.json'))
        require(receipt == {'authorization_state': 'draft awaiting owner review', 'base': '9fd843d2fd5fcb82b0a9c90b88629175e06fc68f', 'baseline': {'check_id': 141137056037, 'check_sha256': '1ea54632c7f7c9996bef59d75b88126a6e41c17166b2977a3e4f38dc28114bd3', 'previous_merge': {'candidate': '4858b77866ad69bc0103512d350b14a8d0e77045', 'ci_attempt': 2, 'ci_run': 46139149669, 'consumer_run': 46194764670, 'main': '9fd843d2fd5fcb82b0a9c90b88629175e06fc68f', 'merge_commit': '9fd843d2fd5fcb82b0a9c90b88629175e06fc68f', 'merged': True, 'native_gate': 141137425198, 'pr': 281, 'source_ref': 'refs/heads/codex/issue8-organization-task-chain', 'terminal_check_id': 141137056037, 'terminal_run': 46195497410}}, 'blobs': {'controller/organization_access.go': '58512f6674745972c49a520ca5f8396e04b05be7', 'model/organization_access.go': 'eb741dab49f567326c50d255d56e3c0a29c9dbf3', 'model/organization_task_charge.go': '1da85acb8a0cb2ec6d1c4e2e626b23439b56ae20', 'model/task.go': '27ccda8da41d8bc7aea79f643730d74f6ed7875d', 'router/organization_wallet_task_test.go': '16f8a0b9598d11f76e43af5ca389558cfd226607', 'service/legacy_media_read.go': '772460aad45d7c09d4a9c9c949f11b6624da4488', 'service/organization_wallet_task.go': '52bf1ec634d5cbbb745deafe73b494fcfd3d7adf'}, 'cases_each': 9, 'databases': ['SQLite 3.50.4', 'PostgreSQL 15.20', 'MySQL 8.0.46'], 'existing_sqlite_regression': 1, 'head': '2f07c578d9e3e907a452c0bbabd960d562a628d9', 'hosted': {'attempt': 1, 'passed_job_ids': [141285030082, 141285059046, 141285059047, 141285059056], 'premerge_commit': '267b4f4cb022f9d8dfcacea067f8cedb99f33d70', 'run': 46243400464, 'unsigned_native_gate': 141286838262, 'workflow_blob': 'c123990e4a8c9fd981b721455a8edbc65b62dfc5'}, 'nine_layers_reexecuted': False, 'pr': 282, 'race_each': 1, 'review': {'base': '9fd843d2fd5fcb82b0a9c90b88629175e06fc68f', 'candidate_tree': 'a61d8cb2eb91b967c98d2e06929d60ccd5e85ebb', 'patch_sha256': 'fa8e47c95f23ce5d15292735b5ec05c3a6a6a25c99769af4f40efab0da09df0c', 'race_log_sha256': 'ef245dd1dceb80116ae69c4ba574ecb8f3312ef4139ecbc6d0ec93b890252f06', 'reviewer': 'hydra_review', 'scope': ['private organization task artifact after atomic success', 'expired reservation cleanup before dispatch and cross-process dispatch race'], 'suite_log_sha256': 'aedb09ef8af35bb1805cbe239b12cf6fcbe467f47592b5694f7f23d9d0fddacb', 'verdict': 'ACCEPT_SCOPED'}, 'subject_paths': ['controller/organization_access.go', 'model/organization_access.go', 'model/organization_task_charge.go', 'model/task.go', 'router/organization_wallet_task_test.go', 'service/legacy_media_read.go', 'service/organization_wallet_task.go'], 'tree': 'a61d8cb2eb91b967c98d2e06929d60ccd5e85ebb'}, 'wrong reviewed candidate receipt')
        require((receipt['pr'], receipt['head'], receipt['base'], receipt['tree']) == (PR, HEAD, BASE, TREE) and
                receipt['subject_paths'] == list(FILES) and receipt['blobs'] == BLOBS and
                receipt['review']['patch_sha256'] == MEMBERS['candidate.patch'] and
                receipt['review']['suite_log_sha256'] == MEMBERS['test.log'] and
                receipt['review']['race_log_sha256'] == MEMBERS['test-race.log'],
                'receipt does not bind the reviewed organization task delivery')



def current_subject(policy, reader, identity):
    base = reader.repository()
    pr = reader.pull(PR)
    repo_id = identity['repository_id']
    policy.require(base['id'] == repo_id and base['full_name'] == policy.REPOSITORY and
                   pr['number'] == PR and pr['state'] == 'open' and pr['merged'] is False and pr['draft'] is False and pr['changed_files'] == len(FILES) and
                   pr['head']['repo']['id'] == pr['base']['repo']['id'] == repo_id and
                   pr['head']['repo']['full_name'] == pr['base']['repo']['full_name'] == policy.REPOSITORY and
                   pr['head']['sha'] == HEAD and pr['head']['ref'] == BRANCH and
                   pr['base']['sha'] == BASE and pr['base']['ref'] == 'main', 'current organization task delivery PR subject changed')
    commit = reader.commit(HEAD)
    policy.require(commit['sha'] == HEAD and commit['tree']['sha'] == TREE and
                   [row['sha'] for row in commit['parents']] == [BASE], 'wrong organization task delivery candidate tree or parents')
    policy.verify_hosted_jobs(reader, HOSTED, identity)


def historical_baseline(policy, reader, fetch=None):
    previous = policy.organization_task_chain_delta
    evidence = policy.consumer.evidence
    older = previous.historical_baseline(policy, reader, fetch)
    check = reader.check(PR281_C2)
    proof = evidence.decode(check['output']['text'])
    policy.require(check['id'] == PR281_C2 and policy.consumer.digest(proof) == PR281_PROOF and
                   (proof['candidate_sha'], proof['candidate_tree'], proof['consumer_run'], proof['terminal_run']) ==
                   (BASELINE['candidate_sha'], BASELINE['candidate_tree'], PR281_A, PR281_B),
                   'wrong signed PR281 baseline')
    signed = evidence.github_time(check, 'completed_at')
    policy.validate_gate(check, proof, completed=True)
    ref = proof['artifact']
    previous.validate_reference(ref, signed)
    policy.require(ref['identity']['consumer_sha'] == R31 and
                   policy.consumer.canonical(proof) == policy.consumer.canonical(previous.result(ref, PR281_B, older)),
                   'signed PR281 evidence differs from reviewed contract')
    done = previous.verify_approvals(policy, reader, ref, PR281_B, signed)
    policy.require(done <= evidence.github_time(check, 'started_at'), 'PR281 signature predates its reviews')
    prior_run = reader.run(previous.HOSTED['run_id'], previous.HOSTED['attempt'])
    repo_id = ref['identity']['repository_id']
    policy.require(prior_run['id'] == previous.HOSTED['run_id'] and
                   prior_run['run_attempt'] == previous.HOSTED['attempt'] and
                   prior_run['workflow_id'] == policy.CI_WORKFLOW_ID and prior_run['path'] == '.github/workflows/ci.yml' and
                   prior_run['event'] == 'pull_request' and prior_run['head_sha'] == previous.HEAD and
                   prior_run['repository']['id'] == prior_run['head_repository']['id'] == repo_id and
                   reader.hosted_workflow_blob(previous.HEAD) == previous.HOSTED['workflow_blob'],
                   'historical PR281 hosted run or workflow blob changed')
    policy.verify_hosted_job_steps(reader, previous.HOSTED, previous.HEAD)
    if fetch is not None:
        previous.validate_package(policy, fetch(ref['artifact']['commit']))
    pr = reader.pull(281)
    merged = reader.commit(BASE)
    policy.require(pr['number'] == 281 and pr['state'] == 'closed' and pr['merged'] is True and
                   pr['merge_commit_sha'] == BASE and pr['head']['sha'] == BASELINE['candidate_sha'] and
                   pr['base']['ref'] == 'main' and pr['base']['repo']['id'] == repo_id and
                   merged['sha'] == BASE and merged['tree']['sha'] == BASELINE['candidate_tree'] and
                   [row['sha'] for row in merged['parents']] == [previous.BASE, previous.HEAD], 'wrong historical PR281 merge')
    run = reader.run(BASELINE['native_run'], BASELINE['native_attempt'])
    policy.require(run['id'] == BASELINE['native_run'] and run['run_attempt'] == BASELINE['native_attempt'] and
                   run['head_sha'] == BASELINE['candidate_sha'] and
                   run['repository']['id'] == run['head_repository']['id'] == repo_id and
                   run['path'] == '.github/workflows/ci.yml' and run['event'] == 'pull_request' and
                   run['workflow_id'] == policy.CI_WORKFLOW_ID and
                   run['status'] == 'completed' and run['conclusion'] == 'success', 'historical PR281 native gate did not pass')
    gate = policy.successful_job(reader.jobs(BASELINE['native_run'], BASELINE['native_attempt']), policy.GATE, BASELINE['candidate_sha'],
                                 ('Verify hosted jobs and authenticated exact-candidate quality',))
    policy.require(gate['id'] == PR281_NATIVE_JOB and gate['run_id'] == BASELINE['native_run'] and gate['run_attempt'] == BASELINE['native_attempt'] and
                   signed <= evidence.github_time(gate, 'started_at') <= evidence.github_time(gate, 'completed_at') <=
                   evidence.github_time(pr, 'merged_at') <= ref['identity']['release_expires_at'],
                   'PR281 native green and merge outside historical publication')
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
        policy.require(type(terminal_run) is int and terminal_run != consumer_run, 'separate organization task delivery terminal required')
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
            'release_expires_at': identity['release_expires_at'], 'admission_id': 'pr282-organization-task-delivery-' + HEAD,
            'invocation': consumer_intent(reference['artifact'], identity['consumer_sha'], reference['nonce'])}


def verify(policy, reference, reader, fetch, terminal_run, now, *, active=False, staged_at=None):
    validate_reference(reference, now)
    policy.require(callable(fetch) and (active or terminal_run is not None), 'both reviewed organization task delivery jobs required')
    done = verify_approvals(policy, reader, reference, terminal_run, now, active=active)
    if staged_at is not None:
        policy.require(done is not None and done <= staged_at <= now, 'organization task delivery result staged before terminal completion')
    proof = historical_baseline(policy, reader, fetch)
    validate_package(policy, fetch(ARCHIVE['commit']))
    current_subject(policy, reader, reference['identity'])
    request = result(reference, terminal_run, proof)
    if terminal_run is None:
        request['schema'] = 'box-quality-organization-task-delivery-consumer/v32'
    return request


def prescreen(policy, artifact, reader, fetch):
    policy.require(canonical(artifact) == canonical(ARCHIVE) and callable(fetch), 'wrong organization task delivery preflight artifact')
    current_subject(policy, reader, {'repository_id': 1423238398, 'head_repository_id': 1423238398, 'pull_number': PR,
                                    'base_sha': BASE, 'candidate_sha': HEAD})
    historical_baseline(policy, reader, fetch)
    validate_package(policy, fetch(ARCHIVE['commit']))
    return {'candidate_sha': HEAD, 'candidate_tree': TREE, 'baseline': BASELINE, 'hosted': HOSTED, 'artifact': artifact}


def private_fetch(policy, token):
    old_fetch = policy.organization_task_chain_delta.private_fetch(policy, token)
    evidence = policy.consumer.evidence

    def fetch(commit):
        if commit != ARCHIVE['commit']:
            return old_fetch(commit)
        path = '/repos/' + evidence.EVIDENCE_REPOSITORY
        repo = policy.consumer.api(path, token)
        policy.require(repo['id'] == evidence.EVIDENCE_REPOSITORY_ID and
                       repo['full_name'] == evidence.EVIDENCE_REPOSITORY and repo['private'] is True,
                       'wrong private organization task delivery evidence repository')
        request = urllib.request.Request('https://api.github.com' + path + '/contents/' + ARCHIVE['path'] + '?ref=' + commit,
            method='GET', headers={'Authorization': 'Bearer ' + token, 'Accept': 'application/vnd.github.raw+json',
                                   'X-GitHub-Api-Version': '2022-11-28'})
        with urllib.request.build_opener(policy.consumer.NoRedirect).open(request, timeout=30) as response:
            return response.read(ARCHIVE['bytes'] + 1)
    return fetch


def verify_dispatch(policy, environment, *, terminal, clock):
    evidence = policy.consumer.evidence
    trusted = environment['BOX_FORMAL_CONSUMER_SHA']
    policy.require(environment['GITHUB_EVENT_NAME'] == 'workflow_dispatch' and environment['GITHUB_REF'] == CONTROL_REF and
                   environment['GITHUB_REPOSITORY'] == policy.REPOSITORY and environment['GITHUB_REPOSITORY_ID'] == '1423238398' and
                   environment['GITHUB_WORKFLOW_REF'] == policy.REPOSITORY + '/' + evidence.WORKFLOW_PATH + '@' + CONTROL_REF and
                   environment['GITHUB_RUN_ATTEMPT'] == '1' and environment['GITHUB_ACTOR_ID'] == str(evidence.TRIGGER_ID) and
                   environment['GITHUB_SHA'] == environment['GITHUB_WORKFLOW_SHA'] == trusted, 'wrong native organization task delivery dispatch')
    reference = evidence.decode(environment['BOX_FORMAL_ADMISSION'])
    run = int(environment['GITHUB_RUN_ID'])
    validate_reference(reference, int(clock()))
    policy.require(trusted == reference['identity']['consumer_sha'] and (run != reference['consumer_run']) == terminal,
                   'wrong protected organization task delivery run')
    if terminal:
        for field, key in [('BOX_FORMAL_HOSTED_RUN_ID', 'run_id'), ('BOX_FORMAL_HOSTED_RUN_ATTEMPT', 'attempt'),
                           ('BOX_FORMAL_HOSTED_CI_BLOB', 'workflow_blob')]:
            policy.require(environment[field] == str(HOSTED[key]), 'wrong organization task delivery hosted run pin')
    token = environment['BOX_FORMAL_EVIDENCE_TOKEN']
    policy.require(token and token != environment['GITHUB_TOKEN'], 'dedicated private evidence reader required')
    checked = verify(policy, reference, policy.GitHubReader(environment['GITHUB_TOKEN']), private_fetch(policy, token),
                     run if terminal else None, int(clock()), active=True)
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
    policy.reader_stage('r32_native_event')
    event = policy.ci_premerge_event(environment)
    policy.require(environment['GITHUB_EVENT_NAME'] == 'pull_request' and environment['GITHUB_RUN_ID'] == str(HOSTED['run_id'])
                   and event['number'] == PR and event['pull_request']['head']['sha'] == HEAD, 'wrong native organization task delivery gate')
    policy.reader_stage('r32_c2_lookup')
    check = reader.formal_quality_check(HEAD)
    policy.reader_stage('r32_c2_decode')
    request = policy.consumer.evidence.decode(check['output']['text'])
    now = int(clock())
    reference = request['artifact']
    policy.reader_stage('r32_window')
    validate_reference(reference, now)
    policy.reader_stage('r32_native_merge_anchor')
    event = native_event_with_verified_base(policy, event, environment, reader)
    policy.reader_stage('r32_ci_binding')
    policy.validate_ci_evidence_reference(event, environment, reference['identity'])
    policy.reader_stage('r32_c2_authenticity')
    policy.validate_gate(check, request, completed=True)
    policy.reader_stage('r32_history')
    proof = historical_baseline(policy, reader)
    policy.reader_stage('r32_receipt_binding')
    terminal = request['terminal_run']
    policy.require(type(terminal) is int and check['id'] not in (C1, PR281_C2) and
                   policy.consumer.canonical(request) == policy.consumer.canonical(result(reference, terminal, proof)),
                   'organization task delivery result differs from exact scope and subjects')
    policy.reader_stage('r32_approvals')
    done = verify_approvals(policy, reader, reference, terminal, now)
    policy.reader_stage('r32_publication_order')
    evidence = policy.consumer.evidence
    evidence.check_times(check, reference['identity'], now)
    policy.require(done <= evidence.github_time(check, 'started_at'), 'organization task delivery signature predates second approval')
    policy.reader_stage('r32_current_candidate')
    current_subject(policy, reader, reference['identity'])
    policy.reader_stage('r32_premerge_readback')
    policy._resolve_ci_candidate(event, environment, reader)
    policy.reader_stage('r32_final_window')
    validate_reference(reference, int(clock()))
    return request
