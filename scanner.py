#!/usr/bin/env python3
"""GitHub Actions Security Scanner."""

import os
import sys
import re
import argparse
import json

try:
    import yaml
except ImportError:
    print("Install PyYAML: pip install pyyaml")
    sys.exit(1)


INJECTION_CONTEXTS = [
    'github.event.issue.title',
    'github.event.issue.body',
    'github.event.pull_request.title',
    'github.event.pull_request.body',
    'github.event.comment.body',
    'github.event.review.body',
    'github.event.discussion.title',
    'github.event.discussion.body',
    'github.head_ref',
    'github.event.pages.*.page_name',
]


def find_workflows(repo_path):
    """Find all workflow YAML files."""
    workflows_dir = os.path.join(repo_path, '.github', 'workflows')
    if not os.path.isdir(workflows_dir):
        return []
    
    workflows = []
    for f in os.listdir(workflows_dir):
        if f.endswith(('.yml', '.yaml')):
            workflows.append(os.path.join(workflows_dir, f))
    return workflows


def scan_workflow(filepath):
    """Scan a single workflow file for security issues."""
    issues = []
    
    with open(filepath, 'r') as f:
        content = f.read()
    
    try:
        workflow = yaml.safe_load(content)
    except yaml.YAMLError:
        return issues
    
    if not workflow or not isinstance(workflow, dict):
        return issues
    
    filename = os.path.basename(filepath)
    
    # Check permissions
    perms = workflow.get('permissions')
    if perms == 'write-all' or perms is None:
        issues.append({
            'file': filename,
            'type': 'broad_permissions',
            'severity': 'medium',
            'details': 'Workflow uses broad permissions. Add explicit permissions key.'
        })
    
    # Check for pull_request_target with checkout
    triggers = workflow.get('on', {})
    has_prt = False
    if isinstance(triggers, dict) and 'pull_request_target' in triggers:
        has_prt = True
    
    jobs = workflow.get('jobs', {})
    if not isinstance(jobs, dict):
        return issues
    
    for job_name, job in jobs.items():
        if not isinstance(job, dict):
            continue
        
        steps = job.get('steps', [])
        if not isinstance(steps, list):
            continue
        
        for i, step in enumerate(steps):
            if not isinstance(step, dict):
                continue
            
            run_cmd = step.get('run', '')
            uses = step.get('uses', '')
            
            # Script injection check
            if run_cmd and '${{' in run_cmd:
                for ctx in INJECTION_CONTEXTS:
                    if ctx in run_cmd:
                        issues.append({
                            'file': filename,
                            'type': 'script_injection',
                            'severity': 'critical',
                            'details': f'User-controlled input "{ctx}" in run command (job: {job_name}, step {i+1})'
                        })
            
            # Secret exposure check
            if run_cmd and 'echo' in run_cmd and 'secrets.' in run_cmd:
                issues.append({
                    'file': filename,
                    'type': 'secret_exposure',
                    'severity': 'critical',
                    'details': f'Secret potentially echoed to logs (job: {job_name}, step {i+1})'
                })
            
            # Unpinned actions
            if uses and '@' in uses:
                ref = uses.split('@')[1]
                if not re.match(r'^[a-f0-9]{40}$', ref):
                    issues.append({
                        'file': filename,
                        'type': 'unpinned_action',
                        'severity': 'medium',
                        'details': f'Action not pinned to SHA: {uses}'
                    })
            
            # Fork PR secrets
            if has_prt and step.get('env'):
                env = step['env']
                if isinstance(env, dict):
                    for k, v in env.items():
                        if isinstance(v, str) and 'secrets.' in v:
                            issues.append({
                                'file': filename,
                                'type': 'fork_pr_secrets',
                                'severity': 'high',
                                'details': f'Secret "{k}" exposed in pull_request_target workflow'
                            })
    
    return issues


def main():
    parser = argparse.ArgumentParser(description='GitHub Actions Security Scanner')
    parser.add_argument('repo_path', help='Path to repository')
    parser.add_argument('--json', action='store_true', help='JSON output')
    parser.add_argument('--fail-on', choices=['critical', 'high', 'medium', 'low'])
    
    args = parser.parse_args()
    
    workflows = find_workflows(args.repo_path)
    if not workflows:
        print(f'No workflow files found in {args.repo_path}/.github/workflows/')
        sys.exit(0)
    
    all_issues = []
    for wf in workflows:
        all_issues.extend(scan_workflow(wf))
    
    if args.json:
        print(json.dumps(all_issues, indent=2))
    else:
        print('GitHub Actions Security Scanner')
        print('=' * 40)
        print(f'Scanned {len(workflows)} workflow files\n')
        
        if not all_issues:
            print('No security issues found!')
        else:
            current_file = None
            for issue in all_issues:
                if issue['file'] != current_file:
                    current_file = issue['file']
                    print(f'\n{current_file}:')
                sev = issue['severity'].upper()
                print(f'  [{sev}] {issue["type"]}')
                print(f'    {issue["details"]}')
            
            summary = {}
            for issue in all_issues:
                s = issue['severity']
                summary[s] = summary.get(s, 0) + 1
            
            print(f'\nSummary: ' + ', '.join(f'{v} {k}' for k, v in summary.items()))
    
    if args.fail_on:
        levels = ['critical', 'high', 'medium', 'low']
        fail_idx = levels.index(args.fail_on)
        for level in levels[:fail_idx + 1]:
            count = sum(1 for i in all_issues if i['severity'] == level)
            if count > 0:
                print(f'\nFAILED: {count} {level} issues found')
                sys.exit(1)


if __name__ == '__main__':
    main()
