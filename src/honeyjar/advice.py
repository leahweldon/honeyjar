"""Short fix advice per credential type. Plain text, no links."""

from __future__ import annotations

ROTATE = "If it may have been exposed, revoke it and issue a new one first."

ADVICE: dict[str, str] = {
    "npm auth token": (
        "Revoke it in your npm account settings, create a granular token limited to the "
        "packages you publish, and reference it as ${NPM_TOKEN} in .npmrc instead of a literal."
    ),
    "npm basic auth": (
        "Replace the username/password pair with a granular npm access token, kept in an "
        "environment variable and referenced as ${NPM_TOKEN}."
    ),
    "npm password": (
        "Remove the password from .npmrc and use a granular npm access token referenced "
        "from an environment variable."
    ),
    "npm token": (
        "Revoke it, issue a granular npm token, and keep it in a secret manager or CI secret "
        "rather than a file."
    ),
    "pypi token": (
        "Revoke it on PyPI and switch to trusted publishing from CI, or a project-scoped token "
        "stored in the OS keychain via keyring."
    ),
    "pypi password": (
        "Stop uploading with a password: use trusted publishing or a project-scoped API token "
        "stored with keyring."
    ),
    "package index password": (
        "Move index credentials into the OS keychain (keyring) or a credential helper and drop "
        "them from the index URL."
    ),
    "cargo registry token": (
        "Revoke it on crates.io, then use cargo's credential-provider setting with the OS "
        "keychain (cargo:macos-keychain, cargo:libsecret or cargo:wincred)."
    ),
    "rubygems api key": (
        "Revoke it on rubygems.org, create a scoped key with MFA required, and avoid keeping it "
        "in ~/.gem/credentials."
    ),
    "github oauth token": (
        "Run `gh auth logout` then `gh auth login` so gh stores the token in the OS keychain "
        "instead of hosts.yml."
    ),
    "github token": (
        "Revoke it in GitHub settings, replace it with a fine-grained token limited to the repos "
        "it needs, and load it from a secret manager when needed."
    ),
    "gitlab token": (
        "Revoke it in GitLab, replace it with a project or group token with minimal scopes and "
        "an expiry date."
    ),
    "git credential": (
        "Switch git to a keychain helper (osxkeychain, libsecret or Git Credential Manager), "
        "delete ~/.git-credentials, and revoke the stored token."
    ),
    "netrc password": (
        "Remove the entry from ~/.netrc and use the tool's own keychain-backed login instead."
    ),
    "aws secret access key": (
        "Deactivate the key in IAM and move to short-lived credentials: `aws configure sso` or "
        "credential_process with a vault."
    ),
    "aws session token": (
        "Session tokens expire, but do not keep them in files: let the AWS CLI's SSO cache or a "
        "credential_process supply them."
    ),
    "aws sso access token": (
        "Run `aws sso logout` when you are done; the cache is refreshed on the next login."
    ),
    "aws sso refresh token": (
        "Run `aws sso logout` to clear the cached refresh token, and keep SSO session lengths "
        "short."
    ),
    "gcloud refresh token": (
        "Run `gcloud auth application-default revoke` and log in again only when you need "
        "application default credentials."
    ),
    "oauth client secret": (
        "This is paired with the gcloud refresh token; revoking application default "
        "credentials removes both."
    ),
    "gcp service account key": (
        "Delete the key in IAM and use workload identity federation or service account "
        "impersonation instead of key files."
    ),
    "azure access token": "Run `az logout` when you are done to clear cached tokens.",
    "azure refresh token": (
        "Run `az logout` to clear the token cache, and keep sign-in sessions short."
    ),
    "azure service principal secret": (
        "Rotate the client secret and prefer certificate credentials or managed identities."
    ),
    "docker registry credential": (
        "Run `docker logout` for the registry and configure a credential helper (credsStore) "
        "so Docker uses the OS keychain."
    ),
    "docker identity token": (
        "Run `docker logout` and configure a credential helper so tokens live in the OS keychain."
    ),
    "kubernetes token": (
        "Replace static tokens with an exec credential plugin (cloud CLI or OIDC login) that "
        "issues short-lived tokens."
    ),
    "kubernetes password": (
        "Disable basic auth on the cluster and use an exec credential plugin instead."
    ),
    "kubernetes client key": (
        "Rotate the client certificate and switch to an exec credential plugin with short-lived "
        "credentials."
    ),
    "kubernetes refresh token": (
        "Move from the deprecated auth-provider to an exec plugin such as kubelogin."
    ),
    "ssh private key": (
        "Add a passphrase (`ssh-keygen -p -f <key>`) or move the key to a hardware token or the "
        "OS agent; remove keys you no longer use."
    ),
    "database password": (
        "Take the password out of the connection string and load it from a secret manager or "
        "environment at run time; rotate it if the file was shared."
    ),
    "url password": "Remove the password from the URL and use a credential helper or keychain.",
    "bearer token": (
        "Revoke the token, and pass secrets to commands through environment variables or files "
        "rather than the command line. Delete the history line."
    ),
    "openai api key": (
        "Revoke it in the OpenAI dashboard, create a project-scoped key, and load it from a "
        "secret manager rather than a config file."
    ),
    "anthropic api key": (
        "Revoke it in the Anthropic console, create a new key with a spend limit, and load it "
        "from a secret manager rather than a file."
    ),
    "stripe secret key": (
        "Roll the key in the Stripe dashboard and use a restricted key with only the "
        "permissions the app needs."
    ),
    "slack token": "Revoke it in the Slack app settings and reissue with minimal scopes.",
    "huggingface token": "Revoke it and create a fine-grained read-only token where possible.",
    "password": "Move the password into a password manager or secret store and rotate it.",
    "generic secret": (
        "Move it into a secret manager or the OS keychain and reference it from the environment."
    ),
}

FALLBACK = "Move it into a secret manager or the OS keychain and rotate it."

# Extra advice keyed by detector, appended to the type advice.
SOURCE_ADVICE: dict[str, str] = {
    "history": "Delete the line from your shell history file.",
    "dotenv": "Keep real values out of .env files that are committed or shared.",
    "ai_tools": "Use the tool's env-var reference syntax so the value never sits in the config.",
}


def advice_for(credential_type: str) -> str:
    return ADVICE.get(credential_type, FALLBACK)
