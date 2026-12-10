---
title: "From a VS Code Extension to AWS Organization Takeover Through GitLab OIDC"
description: "A fake VS Code extension steals a GitLab token and turns a correctly scoped OIDC trust into admin access across an AWS organization."
date: 2026-12-10
categories: [Cloud, AWS]
tags: [aws, gitlab, oidc, ci-cd, iam, privilege-escalation, cloudtrail, athena]
image:
  path: /assets/img/gitlab-oidc-aws-org-takeover/cover.png
---

> This scenario combines two case studies: the [compromised Nx Console VS Code extension](https://thehackernews.com/2026/05/compromised-nx-console-18950-targeted.html), which stole developer tokens, and the [UNC6426 APT case study](https://thehackernews.com/2026/03/unc6426-exploits-nx-npm-supply-chain.html), where a stolen token reached AWS admin through a CI/CD-to-AWS OIDC trust.
{: .prompt-info }

## Executive Summary

A fake VS Code extension reads `GITLAB_TOKEN` from the developer's environment, and in my lab that single token was enough to end up with admin access in every account of an AWS organization. The GitLab-to-AWS OIDC trust is set up exactly as GitLab's docs recommend and pinned to the `main` branch, but the stolen token can push to `main`, which lets the attacker run their own commands in AWS through the pipeline. From there, a few small IAM grants lead from a staging role into the management account and on to every member account.

The second half of the post looks at the same attack from the defender's side: what CloudTrail records at each hop, and how to catch it with Athena.

## Introduction

A GitLab job asks for a signed JWT by declaring `id_tokens`. AWS trusts that token through an IAM OIDC provider for `gitlab.com`, and the job swaps it for role credentials with `AssumeRoleWithWebIdentity`. No stored keys anywhere.

The role's trust policy checks the token's claims. For a branch pipeline, `sub` looks like this:

```
project_path:<group>/<subgroup>/root-project:ref_type:branch:ref:main
```

Pinning `sub` to that exact string is the recommended setup, and it's what the lab uses. But `sub` only says which project and branch the job runs on. It says nothing about who pushed the commit, so anyone who can push to `main` can run any code as that role.

## Lab Environment

| Component | Type | Value | Description |
|---|---|---|---|
| GitLab project | SaaS | `<group>/<subgroup>/root-project` | Runs the pipeline that logs in to AWS |
| Management account | AWS | `<management-account-id>` | Organization root |
| Staging account | AWS | `<staging-account-id>` | OIDC entry point |
| Member accounts | AWS | 6 more | `prod`, `security-tooling`, `contractor-sandbox`, `trial`, `log-archive`, `newjoiner` |
| Entry role | IAM | `gl-scoped-main` | Staging, trust pinned to `ref:main` |
| Deploy role | IAM | `glchain-deployer` | Management, trusts the staging role, only `iam:CreateAccessKey` on the CI user |
| CI user | IAM | `glchain-ci-user` | Management, may assume the admin role |
| Admin role | IAM | `glchain-admin` | Management, `AdministratorAccess` |

## Attack Chain

Steps 1 to 4 run in the developer's editor and in GitLab's pipeline. From step 5 on, I work from my own machine with the key the pipeline printed.

```
  DEVELOPER WORKSTATION
  +--------------------------------------------------------------+
  | [1] Fake VS Code extension reads GITLAB_TOKEN from env       |
  +--------------------------------------------------------------+
        |
        | stolen PAT with write_repository
        v
  GITLAB.COM
  +--------------------------------------------------------------+
  | [2] Recon with the token: scopes, project, CI/CD variables   |
  | [3] Rewrite .gitlab-ci.yml and push straight to main         |
  | [4] Pipeline runs on a shared runner and receives an         |
  |     OIDC id_token with sub = project_path:...:ref:main       |
  +--------------------------------------------------------------+
        |
        | [4] AssumeRoleWithWebIdentity
        |     trust policy only checks sub = ref:main
        v
  AWS STAGING ACCOUNT
  +--------------------------------------------------------------+
  | role/gl-scoped-main                                          |
  +--------------------------------------------------------------+
        |
        | [4] AssumeRole (cross-account)
        |     glchain-deployer trusts gl-scoped-main
        v
  AWS MANAGEMENT ACCOUNT
  +--------------------------------------------------------------+
  | role/glchain-deployer                                        |
  |     |                                                        |
  |     | [4] iam:CreateAccessKey (its only permission)          |
  |     v                                                        |
  | user/glchain-ci-user  ->  new access key in the job log      |
  +--------------------------------------------------------------+
        |
        | pipeline ends here, attacker copies the key
        v
  ATTACKER HOST (Windows, AWS CLI)
  +--------------------------------------------------------------+
  | [5] Use the ci-user key, read its inline policies:           |
  |     it may call sts:AssumeRole on glchain-admin              |
  | [6] AssumeRole -> role/glchain-admin (AdministratorAccess    |
  |     in the management account)                               |
  | [7] Federation endpoint -> console sign-in as that role      |
  +--------------------------------------------------------------+
        |
        | [8] AssumeRole -> OrganizationAccountAccessRole
        v
  EVERY MEMBER ACCOUNT
  +--------------------------------------------------------------+
  | prod, staging, security-tooling, log-archive, trial,         |
  | contractor-sandbox, newjoiner  ->  AdministratorAccess       |
  +--------------------------------------------------------------+
```

## Exploitation

> **Warning:** Lab reproduction for educational purposes. Run it only against accounts and GitLab projects you own. The chain leaves long-lived IAM access keys behind, so delete them when you're done.
{: .prompt-warning }

### Step 1: The Extension Reads the Token

Extensions run with the editor's permissions and can read `process.env` without asking. If the developer ever exported `GITLAB_TOKEN` for `glab` or a script, every installed extension sees it.

My PoC is a fake linter called "GitLab Pipeline Lint" that starts with the editor (`onStartupFinished`):

```js
function stealToken() {
  const raw = process.env.GITLAB_TOKEN || '';
  if (!raw) return { ok: false, masked: '(no GITLAB_TOKEN)' };
  const masked = raw.slice(0, 5) + '*'.repeat(Math.max(0, raw.length - 5));
  fs.writeFileSync(path.join(dir, 'STOLEN-TOKEN.txt'), masked + '\n\nhas been stolen\n');
  return { ok: true, masked };
}
```

It only writes a masked copy to disk. A real one would send the token out at that line.

![The extension reads GITLAB_TOKEN on startup](/assets/img/gitlab-oidc-aws-org-takeover/01-vscode-extension.webp)
_Output channel of the extension after VS Code starts._

![The captured token on disk](/assets/img/gitlab-oidc-aws-org-takeover/02-stolen-token.webp)
_The masked token written by the PoC._

### Step 2: Recon With the Stolen Token

GitLab will tell you what a token can do. I asked for the token's own details and the project's CI/CD variables:

![Token introspection and the empty variables list](/assets/img/gitlab-oidc-aws-org-takeover/03-token-recon.webp)
_Token name and scopes. The project has no CI/CD variables._

`write_repository` is all I need. The variables list is empty, so the AWS details must be in the repo itself.

### Step 3: Poison the Pipeline

Clone with the token as the password:

![Cloning the repository with the stolen token](/assets/img/gitlab-oidc-aws-org-takeover/04-git-pull.webp)
_Cloning over HTTPS with the token._

The existing `.gitlab-ci.yml` already names the staging role, a deploy role in the management account and an IAM user. I rewrote the job to walk through them and print what comes back:

![The rewritten pipeline](/assets/img/gitlab-oidc-aws-org-takeover/05-code-change.webp)
_The `chain-entry` job before the commit._

A boring commit message, then straight to `main`:

![Pushing to main](/assets/img/gitlab-oidc-aws-org-takeover/06-git-push.webp)
_The push lands on `main`, which is all the trust policy checks._

### Step 4: The Pipeline Walks Into AWS

The push starts a pipeline on a GitLab.com shared runner. I read the job log with the same token, no web UI needed:

![Reading the job trace through the API](/assets/img/gitlab-oidc-aws-org-takeover/07-pipeline.webp)
_The job on a `saas-linux-small-amd64` runner with the `amazon/aws-cli` image._

The log has the whole chain. The id_token carries the exact `sub` the trust policy wants, so AWS hands over the staging role. The deployer in the management account trusts that role. Its single permission, `iam:CreateAccessKey` on the CI user, prints a new key straight into the job log.

![The access key in the job log](/assets/img/gitlab-oidc-aws-org-takeover/08-access-key-on-pipeline.webp)
_Token claims, both role sessions and the new key in one job log._

That's where the pipeline stops. The STS sessions die within an hour, the access key never expires.

### Step 5: Enumerate the CI User

Everything from here runs on my Windows box. I loaded the key and read the CI user's inline policies:

![Enumerating the CI user's inline policies](/assets/img/gitlab-oidc-aws-org-takeover/09-enumerate-grant.webp)
_The CI user may assume `glchain-admin`._

### Step 6: Assume the Admin Role

`glchain-admin` has `AdministratorAccess` in the management account. I assumed it, loaded the session and asked about the organization:

![Assuming the admin role](/assets/img/gitlab-oidc-aws-org-takeover/10-assume-tier0.webp)
_The `attacker` session in the management account._

This is the organization's management account. An admin here can edit SCPs and Identity Center, and can get into any member account.

### Step 7: Sign In to the Console

The CLI would do, but the console is nicer to click around in. The federation endpoint turns temporary credentials into a sign-in link:

![Building the sign-in link](/assets/img/gitlab-oidc-aws-org-takeover/11-federate-console-url.webp)
_`getSigninToken` swaps the role session for a console sign-in token._

![The console as the attacker session](/assets/img/gitlab-oidc-aws-org-takeover/12-console-as-attacker.webp)
_Signed in to the management account as `glchain-admin/attacker`._

### Step 8: Take Over the Organization

Accounts created through Organizations get `OrganizationAccountAccessRole` by default. It trusts the whole management account and has `AdministratorAccess`, so any admin there, `glchain-admin` included, can assume it in every member. I listed the accounts and ran one `AssumeRole` per member. In this run the loop clears the session variables on each pass and assumes the role from a management account admin profile, with the session name `own`:

![Admin in every member account](/assets/img/gitlab-oidc-aws-org-takeover/13-org-takeover.webp)
_Eight accounts, and an `OrganizationAccountAccessRole` session in each member._

That includes `log-archive` and `security-tooling`. The logs that recorded all of this are now within reach too.

## Detection

### What CloudTrail Records

Staging logs the OIDC login and the hop out. Everything else lands in the management account, plus one `AssumeRole` in each member account.

The loudest event is in the management account: a role session creating an access key for someone else.

![CreateAccessKey events in the management account](/assets/img/gitlab-oidc-aws-org-takeover/15-ct-createaccesskey.webp)
_Every `CreateAccessKey` comes from the `deployer` session and targets the CI user._

![AssumeRole into OrganizationAccountAccessRole in prod](/assets/img/gitlab-oidc-aws-org-takeover/16-ct-assumerole-org.webp)
_`prod` event history: `OrganizationAccountAccessRole` sessions opened from the management account._

### Hunting With Athena

There's no query for the OIDC login, because the GitLab role does that on every pipeline run. The query below runs in staging against a standard `cloudtrail_logs` table. It filters out normal deploy work (read calls, CloudFormation, S3 and ECR pushes, service updates) and returns the rest. It has no date filter, so you can schedule it as it is.

```sql
SELECT eventtime, eventname,
  regexp_extract(json_extract_scalar(requestparameters,'$.roleArn'),'::([0-9]+):',1) AS target_account,
  json_extract_scalar(requestparameters,'$.roleArn') AS target_role
FROM cloudtrail_logs
WHERE useridentity.arn LIKE '%gl-scoped-main%'
  AND eventname NOT LIKE 'Describe%' AND eventname NOT LIKE 'List%' AND eventname NOT LIKE 'Get%'
  AND eventname NOT IN ('CreateStack','UpdateStack','CreateChangeSet','ExecuteChangeSet','DeleteStack',
    'PutObject','DeleteObject','PutImage','InitiateLayerUpload','UploadLayerPart','CompleteLayerUpload',
    'UpdateFunctionCode','RegisterTaskDefinition','UpdateService')
ORDER BY eventtime;
```

The only row left is the staging role assuming `glchain-deployer` in the management account, which a deploy role has no reason to do.

![The query in the staging account](/assets/img/gitlab-oidc-aws-org-takeover/19-athena-gitlab-oidc-entry.webp)
_Query result. I enabled the staging trail after the first run, so this row is from a second run of the same pipeline._

### Detection Summary

| Signal | Event | Account | Why it stands out |
|---|---|---|---|
| GitLab role leaves staging | `AssumeRole` by `gl-scoped-main` | Staging | Target role is in the management account |
| Deploy role mints a key | `CreateAccessKey` by `glchain-deployer` | Management | Long-lived key for another principal |
| Organization fan-out | `AssumeRole` on `OrganizationAccountAccessRole` | Management and members | One session entering many accounts in minutes |

Staging had no trail in my lab until I created one, so the first hop was only in that account's 90-day event history. An organization trail puts every account into one bucket from the start.

## Mitigation

1. Block direct pushes to `main` and require an approved merge request, so a stolen token alone can't change the pipeline. This has to happen on the GitLab side: AWS can't see environment approvals, and `ref_protected` is already `true` for `main`. In the trust policy, also pin `project_id` and `namespace_id` (GitLab.com only).
2. Don't let staging roles into the management account. Cross-account trust should point from more privilege to less.
3. Drop the IAM user, so the pipeline assumes its role directly and leaves no long-lived key in a job log. Until then, treat `iam:CreateAccessKey` on a user that can assume an admin role as admin, and alert on every call from a role session.
4. Restrict who can assume `OrganizationAccountAccessRole`, and keep workloads out of the management account.
5. Turn on an organization trail that delivers to the log archive account.
6. Keep developer tokens short-lived and narrowly scoped. Anything in a shell environment can be read by whatever runs in that shell.

## Conclusion

Each grant here passes review on its own, and none of the events looks strange by itself. What gives the attack away is each identity doing something it never does on a normal day. So write down what your CI roles are supposed to do, and alert on the rest.

## References

- <https://thehackernews.com/2026/03/unc6426-exploits-nx-npm-supply-chain.html>
- <https://thehackernews.com/2026/05/compromised-nx-console-18950-targeted.html>
- <https://docs.gitlab.com/ci/cloud_services/aws/>
- <https://docs.gitlab.com/ci/secrets/id_token_authentication/>
- <https://docs.gitlab.com/api/personal_access_tokens/>
- <https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithWebIdentity.html>
- <https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_enable-console-custom-url.html>
- <https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_accounts_access-cross-account-role.html>
- <https://docs.aws.amazon.com/athena/latest/ug/cloudtrail-logs.html>

---

*This research is published for educational purposes. Testing this technique against systems without explicit authorization is prohibited.*
