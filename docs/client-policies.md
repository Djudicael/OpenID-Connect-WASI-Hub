# Enforce client configuration with policies

[Documentation home](README.md) · [Use cases](README.md#use-cases)

Client policies let realm administrators apply the same application security rules consistently. A policy selects applications, then applies one or more reusable security profiles whenever an application is registered or changed. Delegated administrators need `clients:read` to view and test policies and `clients:write` to manage them.

Open **Client Policies** in the administration console and select a realm.

## Create a security profile

Open **Security profiles**, enter a name and choose the requirements to enforce (or click **Load FAPI 2.0 preset** to populate the full FAPI 2.0 Security Profile baseline in one click). A profile can:

- require PKCE (`S256`);
- require HTTPS redirect addresses, with an optional exception for local loopback addresses;
- limit grant types, scopes, and client authentication methods;
- require a public or confidential application;
- limit the number of redirect addresses;
- require pairwise subject identifiers;
- require mTLS certificate-bound access tokens (`cnf.x5t#S256`);
- enforce the **FAPI 2.0 Security Profile** (confidential client, PKCE `S256`, HTTPS-only redirect URIs without loopback HTTP, `private_key_jwt` / `tls_client_auth` / `self_signed_tls_client_auth`, and sender-constrained tokens).

Choose **Create profile**. Profiles are reusable, display summary requirement badges in the list, and can be assigned to several policies.

![The Client Policies page showing the Secure browser baseline and FAPI 2.0 Security Profile with requirement badges](assets/client-policies/security-profiles.png)

## Create a policy

Open **Policies**, enter a name, and select at least one security profile. Lower priority numbers are evaluated first.

Use conditions to select the applications covered by the policy:

- **Client type** selects public or confidential applications.
- **Client ID pattern** supports `*` for any sequence and `?` for one character.
- **Requested grant types** and **Requested scopes** select applications by their configuration.
- **Registration source** applies the policy to administration changes, dynamic registration, or both.

Conditions in one policy are combined. An application must match every configured condition before the profiles are applied. A policy with no optional filters applies to every application from the selected registration sources.

![The policy editor showing a policy for public browser applications](assets/client-policies/policies.png)

Enabled policies are enforced when an administrator creates or edits an application, enables or disables CIBA, assigns a client scope, or when an application uses dynamic client registration. A rejected request includes the policy, profile, and requirement that failed. Correct the application configuration and submit it again.

## Check an existing application

Open **Test a client**, choose an application and the change source, then choose **Evaluate**. The result lists the matched policies and every failed requirement. Testing does not change the application.

![A successful policy evaluation for the Customer portal application](assets/client-policies/evaluation.png)

## Change or remove a policy

Use **Edit** to change conditions, evaluation order, profiles, or enabled status. Disabled policies remain configured but are skipped during evaluation.

Delete a policy when it is no longer needed. A security profile cannot be deleted while a policy uses it; remove the profile from those policies first. Policy configuration is included when a realm is exported and restored when that realm is imported.
