---
title: "OAuth resource management"
description: "Configure resource policies and dynamic registration on the v4.39.28 fork."
---

## Enable the administration page

Configure an OIDC issuer with a signing key and an authentication backend that supplies groups.
Enable both settings below and set the administrator group to a group you control.

```yaml
administration:
  enabled: true
  enable_oauth_resource_management: true
  admin_group: authelia-admin
```

Open **Settings → OAuth resources and clients** and complete administrator verification. Under **Resources**, enter the resource URI, display name, scopes, required group and authentication level. Under **Registration**, select the client authentication methods and registration limits, then enable registration. The installation starts with an empty resource list and registration closed. The issuer can start with an empty static client list when management is enabled.

Clients discover the registration endpoint from the issuer metadata and receive their own client IDs. When registration is open, each client supplies its own HTTPS or HTTP loopback callback URLs. Earlier installation-wide callback lists and the loopback switch no longer restrict registration. Authorization binds the callback to the registered client. Native HTTP callbacks on 127.0.0.1 or [::1] may vary the listening port. During authorization each client requests one resource and its scopes, uses S256 PKCE, and obtains the user's explicit consent. Membership and the required authentication level are evaluated by Authelia. The issuer uses the default empty sector for dynamic clients.

Resource servers obtain public keys from the trusted issuer's JWKS and verify the JWT access token's signature, type, issuer, exact audience, timestamps and granted scopes. Application account mapping and ownership checks belong to the resource server. Access tokens expire after five minutes. A resource server relying on local verification may continue accepting an already issued token until its expiry.

## Administrator authentication

Set `administration.oauth_resource_password_only` to `true` to use an administrator's password login on the issuer portal for registry access. An existing session or a browser without the host-only cookie prompts for the account password once. Both modes verify current membership of the administrator group on every management request. The default mode uses the administrator elevated session.

## Database compatibility

This branch starts at upstream v4.39.28 schema 29. Its schema 30 stores configuration and dynamic clients alongside existing OAuth data. Other upstream branches have a different schema 30. Before changing migration lines, retain a complete database backup, export the registry settings and plan for client re-registration if their records will be dropped. Use the binary that owns the current schema to migrate a copy back to version 29. Verify authentication, OAuth grants and subject mappings on the copy before switching. Pointing a different release at the live database can apply incompatible migrations.

Browser session continuity also depends on retaining the session store, secret, cookie name and cookie domain. An existing session must still be valid.
