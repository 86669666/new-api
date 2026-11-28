"""Formal evidence reuse for PR #281 isolated organization task chain."""
from hashlib import sha256
import io
import json
import re
import urllib.request
import zipfile


PR = 281
HEAD = '4858b77866ad69bc0103512d350b14a8d0e77045'
TREE = '9dac3e1d0444f16ef11dd7525ac1088280b4e313'
BASE = '15774ac9055f35d7860220a86707f9e1a2a3162e'
BRANCH = 'codex/issue8-organization-task-chain'
CONTROL_REF = 'refs/heads/codex/formal-quality-r31'
REFERENCE_SCHEMA = 'box-formal-organization-task-chain-delta-ref/v31'
TERMINAL_SCHEMA = 'box-quality-terminal/v31'
SCOPE = 'organization-task-chain'
C1 = 135232975120
PR280_C2 = 140959506748
PR280_PROOF = 'f4cca11ff00a1a95ace400511f68abfffdf9a4b822fc05253dfd8c223d1db29a'
PR280_A = 46137259903
PR280_B = 46138241532
PR280_NATIVE_JOB = 140960081727
R30 = '04aeb4de0098be6fc4b52e704f8ba69e21b6341f'
HOSTED = {'attempt': 1, 'run_id': 46139149669, 'workflow_blob': 'c123990e4a8c9fd981b721455a8edbc65b62dfc5'}
NATIVE_MERGE = '5c73901992cba2a9a34d91e1833b7d07e9d15d6a'
BASELINE = {'pull_number': 280, 'candidate_sha': '03ea9f438f0657c2645da16185d860aa25281f71', 'candidate_tree': '2e9ad057fd3c196b897210aa142b0b3e91f4d548', 'merge_commit': '15774ac9055f35d7860220a86707f9e1a2a3162e', 'terminal_check_id': 140959506748, 'native_run': 46135533594, 'native_attempt': 2, 'native_job': 140960081727}
MANIFEST = 'c5cde8d844508c2a5c9e0bec9378b3f09f9dbad018af3ac9555122e319ff1df8'
ARCHIVE = {'commit': 'd489ca5d8154a3f2dd410c262e96308692b69f74', 'path': 'preparation/pr281-4858b77-organization-task-chain-r31.zip', 'bytes': 20297, 'sha256': '5af1630441e819c73c5cca2797c0074cfdc5cb34716ff571451b370c606d0dee'}
BLOBS = {'controller/organization_access.go': 'bd7f6d27768ac88efecd689980412e4026cb6a11', 'controller/organization_wallet_sync.go': '5f5d5aa3f960f1fbf7ad6ecff4e32ca452eed153', 'model/organization_access.go': 'd741f5f582bd2dd38ce6ac1191714d30671afcc7', 'model/organization_charge.go': '03774fccdd5db830e1d78aa7793215f811055317', 'model/organization_task_charge.go': '507c9c74e31ec0c5ecf0e33231d17513a7999dbf', 'router/organization_wallet_task_test.go': '538596b157fc6e51cd1f07a8bec987e2a0128fa3', 'service/organization_wallet_task.go': '327a69f422f762e61ca5617ab84395f3d9158872'}
MEMBERS = {'build-corrected.log': '21afd54eac98cef6295911bbb075d7aa83748b0128693469cc6aabca3bbb96ed', 'build-germany.sh': '5d74b5299219efa688c1c8d58c08dab02259f0219e9d1f6066fecf7c9adc5b52', 'candidate-files.sha256': '96f5fe5d352c176cfd9f28267e73dfea1b50a861e3a665667b3cffe625580615', 'candidate.patch': 'f8b68a5698055196da0cc983c4ecc44ada50a032343b703bd6d8be262f1c9a32', 'cleanup.log': 'a94a0132d5e9caf152f7b30c6fede3d9b90a3405d3a5412144f062e2db6f5985', 'receipt.json': '9bda217b94ecb6dbd0736e399e646d63ca58515da51976b303520ccafb21af49', 'run-final-germany.sh': 'e4a8edd475b0721294a4d8e4d83c64c868a45f1c731f4f7a898b0c2c5acd15ba', 'test-corrected.log': '1ba6c8447bcc09544e83766503e7636c95a9636cdaac7392666358fa52c8be99'}
FILES = tuple(BLOBS)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False, ensure_ascii=True).encode('ascii')


def descriptor():
    return ARCHIVE.copy()


def consumer_intent(artifact, control, nonce):
    if (canonical(artifact) != canonical(ARCHIVE) or not re.fullmatch('[a-f0-9]{40}', control) or
            control == R30 or not re.fullmatch('[a-f0-9]{32}', nonce)):
        raise ValueError('invalid organization task chain delta selection')
    bound = {'artifact': artifact, 'baseline': BASELINE, 'tree': TREE, 'head': HEAD,
             'hosted': HOSTED, 'control': control, 'nonce': nonce}
    return sha256(canonical(bound)).hexdigest()


def make_reference(artifact, control, consumer_run, opened, nonce):
    consumer_intent(artifact, control, nonce)
    if type(consumer_run) is not int or consumer_run <= 0 or type(opened) is not int or opened <= 0:
        raise ValueError('invalid organization task chain delta approval times')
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
        raise ValueError('invalid or expired organization task chain delta reference')


def validate_package(policy, raw):
    require = policy.require
    decode = policy.consumer.evidence.decode
    require(type(raw) is bytes and len(raw) == ARCHIVE['bytes'] and sha256(raw).hexdigest() == ARCHIVE['sha256'],
            'wrong immutable organization task chain archive')
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        require(sorted(archive.namelist()) == sorted((*MEMBERS, 'manifest.json')),
                'incorrect organization task chain inventory')
        manifest = archive.read('manifest.json')
        require(sha256(manifest).hexdigest() == MANIFEST and
                {name: sha256(archive.read(name)).hexdigest() for name in MEMBERS} == MEMBERS,
                'unreviewed organization task chain member')
        data = decode(manifest)
        require(data == dict(kind='pr281-organization-task-chain/v1', pull=PR, head=HEAD, tree=TREE,
                             base=BASE, paths=list(FILES), hosted=HOSTED, blobs=BLOBS,
                             baseline_terminal=PR280_C2, members=MEMBERS),
                'wrong organization task chain evidence subjects')
        receipt = decode(archive.read('receipt.json'))
        require(receipt == {'baseline': '15774ac9055f35d7860220a86707f9e1a2a3162e', 'baseline_terminal': 140959506748, 'candidate_tree': '9dac3e1d0444f16ef11dd7525ac1088280b4e313', 'cases_per_database': 5, 'evidence': {'build-corrected.log': '21afd54eac98cef6295911bbb075d7aa83748b0128693469cc6aabca3bbb96ed', 'build-germany.sh': '5d74b5299219efa688c1c8d58c08dab02259f0219e9d1f6066fecf7c9adc5b52', 'candidate-files.sha256': '96f5fe5d352c176cfd9f28267e73dfea1b50a861e3a665667b3cffe625580615', 'cleanup.log': 'a94a0132d5e9caf152f7b30c6fede3d9b90a3405d3a5412144f062e2db6f5985', 'run-final-germany.sh': 'e4a8edd475b0721294a4d8e4d83c64c868a45f1c731f4f7a898b0c2c5acd15ba', 'test-corrected.log': '1ba6c8447bcc09544e83766503e7636c95a9636cdaac7392666358fa52c8be99'}, 'executed_nine_layers': False, 'head': '4858b77866ad69bc0103512d350b14a8d0e77045', 'image': 'sha256:75be0c951f2f540ba66897f329084d443e8f77cf9782eb8c7a74e88deefd6500', 'independent_review': 'ACCEPT_SCOPED', 'patch': 'f8b68a5698055196da0cc983c4ecc44ada50a032343b703bd6d8be262f1c9a32', 'regression_roots': ['TestOrganizationWalletSync', 'TestOrganizationTaskReadLifecycle'], 'scope': ['organization task submit', 'poll process restart after durable handle', 'atomic terminal settlement and release', 'organization list and status detail'], 'tested': ['SQLite 3.50.4', 'PostgreSQL 15.20', 'MySQL 8.0.46']}, 'wrong reviewed candidate receipt')
        require(receipt['head'] == HEAD and receipt['baseline'] == BASE and receipt['candidate_tree'] == TREE and
                receipt['patch'] == MEMBERS['candidate.patch'] and
                all(MEMBERS[name] == digest for name, digest in receipt['evidence'].items()),
                'wrong candidate evidence match')



def current_subject(policy, reader, identity):
    base = reader.repository()
    pr = reader.pull(PR)
    repo_id = identity['repository_id']
    policy.require(base['id'] == repo_id and base['full_name'] == policy.REPOSITORY and
                   pr['number'] == PR and pr['state'] == 'open' and pr['merged'] is False and pr['draft'] is False and pr['changed_files'] == len(FILES) and
                   pr['head']['repo']['id'] == pr['base']['repo']['id'] == repo_id and
                   pr['head']['repo']['full_name'] == pr['base']['repo']['full_name'] == policy.REPOSITORY and
                   pr['head']['sha'] == HEAD and pr['head']['ref'] == BRANCH and
                   pr['base']['sha'] == BASE and pr['base']['ref'] == 'main', 'current organization task chain PR subject changed')
    commit = reader.commit(HEAD)
    policy.require(commit['sha'] == HEAD and commit['tree']['sha'] == TREE and
                   [row['sha'] for row in commit['parents']] == [BASE], 'wrong organization task chain candidate tree or parents')
    policy.verify_hosted_jobs(reader, HOSTED, identity)


def historical_baseline(policy, reader, fetch=None):
    previous = policy.organization_wallet_sync_delta
    evidence = policy.consumer.evidence
    older = previous.historical_baseline(policy, reader, fetch)
    check = reader.check(PR280_C2)
    proof = evidence.decode(check['output']['text'])
    policy.require(check['id'] == PR280_C2 and policy.consumer.digest(proof) == PR280_PROOF and
                   (proof['candidate_sha'], proof['candidate_tree'], proof['consumer_run'], proof['terminal_run']) ==
                   (BASELINE['candidate_sha'], BASELINE['candidate_tree'], PR280_A, PR280_B),
                   'wrong signed PR280 baseline')
    signed = evidence.github_time(check, 'completed_at')
    policy.validate_gate(check, proof, completed=True)
    ref = proof['artifact']
    previous.validate_reference(ref, signed)
    policy.require(ref['identity']['consumer_sha'] == R30 and
                   policy.consumer.canonical(proof) == policy.consumer.canonical(previous.result(ref, PR280_B, older)),
                   'signed PR280 evidence differs from reviewed contract')
    done = previous.verify_approvals(policy, reader, ref, PR280_B, signed)
    policy.require(done <= evidence.github_time(check, 'started_at'), 'PR280 signature predates its reviews')
    prior_run = reader.run(previous.HOSTED['run_id'], previous.HOSTED['attempt'])
    repo_id = ref['identity']['repository_id']
    policy.require(prior_run['id'] == previous.HOSTED['run_id'] and
                   prior_run['run_attempt'] == previous.HOSTED['attempt'] and
                   prior_run['workflow_id'] == policy.CI_WORKFLOW_ID and prior_run['path'] == '.github/workflows/ci.yml' and
                   prior_run['event'] == 'pull_request' and prior_run['head_sha'] == previous.HEAD and
                   prior_run['repository']['id'] == prior_run['head_repository']['id'] == repo_id and
                   reader.hosted_workflow_blob(previous.HEAD) == previous.HOSTED['workflow_blob'],
                   'historical PR280 hosted run or workflow blob changed')
    policy.verify_hosted_job_steps(reader, previous.HOSTED, previous.HEAD)
    if fetch is not None:
        previous.validate_package(policy, fetch(ref['artifact']['commit']))
    pr = reader.pull(280)
    merged = reader.commit(BASE)
    policy.require(pr['number'] == 280 and pr['state'] == 'closed' and pr['merged'] is True and
                   pr['merge_commit_sha'] == BASE and pr['head']['sha'] == BASELINE['candidate_sha'] and
                   pr['base']['ref'] == 'main' and pr['base']['repo']['id'] == repo_id and
                   merged['sha'] == BASE and merged['tree']['sha'] == BASELINE['candidate_tree'] and
                   [row['sha'] for row in merged['parents']] == [previous.BASE, previous.HEAD], 'wrong historical PR280 merge')
    run = reader.run(BASELINE['native_run'], BASELINE['native_attempt'])
    policy.require(run['id'] == BASELINE['native_run'] and run['run_attempt'] == BASELINE['native_attempt'] and
                   run['head_sha'] == BASELINE['candidate_sha'] and
                   run['repository']['id'] == run['head_repository']['id'] == repo_id and
                   run['path'] == '.github/workflows/ci.yml' and run['event'] == 'pull_request' and
                   run['workflow_id'] == policy.CI_WORKFLOW_ID and
                   run['status'] == 'completed' and run['conclusion'] == 'success', 'historical PR280 native gate did not pass')
    gate = policy.successful_job(reader.jobs(BASELINE['native_run'], BASELINE['native_attempt']), policy.GATE, BASELINE['candidate_sha'],
                                 ('Verify hosted jobs and authenticated exact-candidate quality',))
    policy.require(gate['id'] == PR280_NATIVE_JOB and gate['run_id'] == BASELINE['native_run'] and gate['run_attempt'] == BASELINE['native_attempt'] and
                   signed <= evidence.github_time(gate, 'started_at') <= evidence.github_time(gate, 'completed_at') <=
                   evidence.github_time(pr, 'merged_at') <= ref['identity']['release_expires_at'],
                   'PR280 native green and merge outside historical publication')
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
        policy.require(type(terminal_run) is int and terminal_run != consumer_run, 'separate organization task chain terminal required')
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
            'release_expires_at': identity['release_expires_at'], 'admission_id': 'pr281-organization-task-chain-' + HEAD,
            'invocation': consumer_intent(reference['artifact'], identity['consumer_sha'], reference['nonce'])}


def verify(policy, reference, reader, fetch, terminal_run, now, *, active=False, staged_at=None):
    validate_reference(reference, now)
    policy.require(callable(fetch) and (active or terminal_run is not None), 'both reviewed organization task chain jobs required')
    done = verify_approvals(policy, reader, reference, terminal_run, now, active=active)
    if staged_at is not None:
        policy.require(done is not None and done <= staged_at <= now, 'organization task chain result staged before terminal completion')
    proof = historical_baseline(policy, reader, fetch)
    validate_package(policy, fetch(ARCHIVE['commit']))
    current_subject(policy, reader, reference['identity'])
    request = result(reference, terminal_run, proof)
    if terminal_run is None:
        request['schema'] = 'box-quality-organization-task-chain-consumer/v31'
    return request


def prescreen(policy, artifact, reader, fetch):
    policy.require(canonical(artifact) == canonical(ARCHIVE) and callable(fetch), 'wrong organization task chain preflight artifact')
    current_subject(policy, reader, {'repository_id': 1423238398, 'head_repository_id': 1423238398, 'pull_number': PR,
                                    'base_sha': BASE, 'candidate_sha': HEAD})
    historical_baseline(policy, reader, fetch)
    validate_package(policy, fetch(ARCHIVE['commit']))
    return {'candidate_sha': HEAD, 'candidate_tree': TREE, 'baseline': BASELINE, 'hosted': HOSTED, 'artifact': artifact}


def private_fetch(policy, token):
    old_fetch = policy.organization_wallet_sync_delta.private_fetch(policy, token)
    evidence = policy.consumer.evidence

    def fetch(commit):
        if commit != ARCHIVE['commit']:
            return old_fetch(commit)
        path = '/repos/' + evidence.EVIDENCE_REPOSITORY
        repo = policy.consumer.api(path, token)
        policy.require(repo['id'] == evidence.EVIDENCE_REPOSITORY_ID and
                       repo['full_name'] == evidence.EVIDENCE_REPOSITORY and repo['private'] is True,
                       'wrong private organization task chain evidence repository')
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
                   environment['GITHUB_SHA'] == environment['GITHUB_WORKFLOW_SHA'] == trusted, 'wrong native organization task chain dispatch')
    reference = evidence.decode(environment['BOX_FORMAL_ADMISSION'])
    run = int(environment['GITHUB_RUN_ID'])
    validate_reference(reference, int(clock()))
    policy.require(trusted == reference['identity']['consumer_sha'] and (run != reference['consumer_run']) == terminal,
                   'wrong protected organization task chain run')
    if terminal:
        for field, key in [('BOX_FORMAL_HOSTED_RUN_ID', 'run_id'), ('BOX_FORMAL_HOSTED_RUN_ATTEMPT', 'attempt'),
                           ('BOX_FORMAL_HOSTED_CI_BLOB', 'workflow_blob')]:
            policy.require(environment[field] == str(HOSTED[key]), 'wrong organization task chain hosted run pin')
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
    policy.reader_stage('r31_native_event')
    event = policy.ci_premerge_event(environment)
    policy.require(environment['GITHUB_EVENT_NAME'] == 'pull_request' and environment['GITHUB_RUN_ID'] == str(HOSTED['run_id'])
                   and event['number'] == PR and event['pull_request']['head']['sha'] == HEAD, 'wrong native organization task chain gate')
    policy.reader_stage('r31_c2_lookup')
    check = reader.formal_quality_check(HEAD)
    policy.reader_stage('r31_c2_decode')
    request = policy.consumer.evidence.decode(check['output']['text'])
    now = int(clock())
    reference = request['artifact']
    policy.reader_stage('r31_window')
    validate_reference(reference, now)
    policy.reader_stage('r31_native_merge_anchor')
    event = native_event_with_verified_base(policy, event, environment, reader)
    policy.reader_stage('r31_ci_binding')
    policy.validate_ci_evidence_reference(event, environment, reference['identity'])
    policy.reader_stage('r31_c2_authenticity')
    policy.validate_gate(check, request, completed=True)
    policy.reader_stage('r31_history')
    proof = historical_baseline(policy, reader)
    policy.reader_stage('r31_receipt_binding')
    terminal = request['terminal_run']
    policy.require(type(terminal) is int and check['id'] not in (C1, PR280_C2) and
                   policy.consumer.canonical(request) == policy.consumer.canonical(result(reference, terminal, proof)),
                   'organization task chain result differs from exact scope and subjects')
    policy.reader_stage('r31_approvals')
    done = verify_approvals(policy, reader, reference, terminal, now)
    policy.reader_stage('r31_publication_order')
    evidence = policy.consumer.evidence
    evidence.check_times(check, reference['identity'], now)
    policy.require(done <= evidence.github_time(check, 'started_at'), 'organization task chain signature predates second approval')
    policy.reader_stage('r31_current_candidate')
    current_subject(policy, reader, reference['identity'])
    policy.reader_stage('r31_premerge_readback')
    policy._resolve_ci_candidate(event, environment, reader)
    policy.reader_stage('r31_final_window')
    validate_reference(reference, int(clock()))
    return request
