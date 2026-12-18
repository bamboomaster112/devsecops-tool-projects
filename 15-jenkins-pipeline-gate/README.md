# 15 · Jenkins: Pipeline as Code with a Security Gate

> Jenkins configured entirely as code, a Jenkinsfile that lives in the app repository, a gate that stops Deploy when a scan fails, a masked deploy token, and the Groovy sandbox stopping a "debug" stage that reads files on the controller.

| | |
|---|---|
| Tool | Jenkins 2.580.3 LTS, Configuration as Code plugin, Gitea 28.5.0 |
| Run | `./15-jenkins-pipeline-gate/run.sh` |
| Builds on | Practical DevSecOps CDP 3.8 to 3.10 (Jenkins pipeline as code, CI and CD) |
| Result | 13 checks |

## Did you know?

- Jenkins started as [Hudson in 2004](https://www.cloudbees.com/jenkins/about?m=0&page=6), written by Kohsuke Kawaguchi at Sun. It was [renamed Jenkins in 2011](https://en.wikipedia.org/wiki/Jenkins_(software)) after a dispute with Oracle over the name.
- [Jenkins 2.0](https://www.jenkins.io/blog/2016/04/26/jenkins-20-is-here/index.html) (April 2016) shipped with the Pipeline plugin on by default, which made the Jenkinsfile in the repository the normal way to define a build.
- A Jenkinsfile loaded from source control always runs in the Groovy sandbox. Step 4 shows what that blocks.

## The idea

| Build | Change | Result |
|---|---|---|
| 1 | First version, Dockerfile with lint errors | fails at Lint; Deploy skipped |
| 2 | Dockerfile fixed | every stage passes; the token prints as `****` |
| 3 | A "debug" stage reads `/etc/passwd` | the sandbox rejects it |
| 4 | Debug stage reverted | passes again |

No one clicks through the Jenkins UI. Users, security, the credential and the job all come from files in this folder, and the pipeline comes from the Jenkinsfile in Git.

## Files

- `jenkins/Dockerfile`: Jenkins LTS plus Hadolint, Gitleaks and Python, and the plugins in `plugins.txt`.
- `jenkins/casc.yaml`: configuration as code: no setup wizard, no anonymous access, an admin user and a `deploy-token` credential, both filled from the environment at start.
- `jenkins/job.xml`: the job: read `Jenkinsfile` from `main` of the app repository on Gitea.
- `app/Jenkinsfile`: four stages: Lint Dockerfile, Secret scan, Unit tests, Deploy.
- `app/Dockerfile.bad`, `app/Dockerfile.good`, `app/server.py`, `app/test_server.py`: the app.
- `run.sh`: starts Jenkins, pushes four commits and checks each build.

## Walkthrough

### Step 0: Start Jenkins, configured entirely as code

The image is built with its plugins, and Jenkins starts on the `kbx-ci` network next to Gitea, bound to `127.0.0.1:8080`. The admin password and deploy token are random for each run and are passed in through the environment, so they are never typed or printed. The checks confirm that the admin can log in, that an anonymous request gets 403, and that the credential exists.

### Step 1: The Jenkinsfile lives in the app repository

The pipeline is code next to the app. `run.sh` pushes the app to Gitea and creates the job, which only says where to find the Jenkinsfile.

### Step 2: Build 1

Hadolint fails the Lint stage. Declarative Pipeline skips every later stage, so Deploy never runs.

### Step 3: Build 2

With the fixed Dockerfile every stage passes. The Deploy stage reads the token with `withCredentials` and echoes it: Jenkins prints `****`, and the check confirms the real value is nowhere in the console log.

### Step 4: Build 3

A commit adds a "debug" stage that reads `/etc/passwd` on the controller. Anyone who can push to the repository can change the Jenkinsfile, so Jenkins runs it in the Groovy sandbox, which rejects `new java.io.File`. The build fails before it can read anything.

### Step 5: Revert, and look at where builds run

The revert passes again. This lab runs builds on the controller (the "Built-In Node") for simplicity. Production Jenkins sets its executors to 0 and builds on agents, so a pipeline cannot touch the controller's files, credentials or configuration.

## How this makes you safer

- Configuration as code makes Jenkins reviewable and rebuildable, with no hand-made settings to drift.
- A failed scan stops the build before Deploy, every time, without anyone deciding to skip it.
- Credentials are masked in logs, and the sandbox limits what a changed Jenkinsfile can do.

## Try this next

1. Set `numExecutors: 0` in `casc.yaml` and add an agent container.
2. Add a `when { branch 'main' }` condition by turning the job into a multibranch pipeline.
3. Try `sh 'echo $TOKEN | base64'` in the Deploy stage and see why masking alone is not enough.

## Sources

- [CloudBees: about Jenkins](https://www.cloudbees.com/jenkins/about?m=0&page=6) and [Wikipedia: Jenkins (software)](https://en.wikipedia.org/wiki/Jenkins_(software)).
- [Jenkins 2.0 is here](https://www.jenkins.io/blog/2016/04/26/jenkins-20-is-here/index.html).
- [Jenkins Configuration as Code plugin](https://plugins.jenkins.io/configuration-as-code/).
