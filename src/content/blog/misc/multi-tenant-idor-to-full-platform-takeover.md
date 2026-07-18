---
title: "Multi-Tenant IDOR to Full Platform Takeover"
date: 2026-07-14T14:49:25+01:00
tags: ["idor", "privilege-escalation", "mass-assignment", "multi-tenant", "keycloak"]
image: ../cloud/abstract.png
author: "hxuu"
showToc: true
TocOpen: false
draft: true
hidemeta: false
comments: false
description: "I found a chain of IDORs and mass assignment bugs in a multi-tenant partner portal that let any chief account take over every tenant."
summary: "A multi-tenant partner portal with zero tenant isolation. Any chief can read, modify, and create accounts across all networks."
canonicalURL: ""
disableHLJS: false
disableShare: false
hideSummary: false
ShowReadingTime: true
ShowBreadCrumbs: true
ShowPostNavLinks: true
ShowRssButtonInSectionTermList: true
UseHugoToc: true
editPost:
    URL: "https://github.com/hxuu/content"
    Text: "Suggest Changes"
    appendFilePath: true
---

## the target

a multi-tenant partner portal. built with Angular and Keycloak for auth. I was given three test accounts at different privilege levels: a chief, a manager, and a seller. the goal was to find out if tenant isolation actually works.

> Spoiler: it doesn't.

## initial recon

The SPA was easy to fingerprint. the page source gives away the framework version, and downloading the main bundle revealed the auth library, observability tooling, and UI components.

the config file was sitting right there at `/assets/config/config.json`. not much to hide. the SPA catch-all routing means every path returns 200 with the same HTML shell -- only static files give proper status codes.

the auth setup supports ROPC grant (Resource Owner Password Credentials), which is convenient for testing. decoding the JWT gave me an access token with chief role and a bunch of manage permissions.

but the real gold was in the `web-origins` claim. the JWT token leaks the *entire* internal microservice architecture -- 40+ internal services, just sitting in the token. that's a full map of every backend service.

## the findings

here's where things get fun. I started testing basic API calls and the whole tenant isolation model fell apart.

### cross-network idor on account update

the account update endpoint doesn't check if the target account belongs to your network. any chief can disable or modify accounts from other networks. I sent a PATCH request to disable an account in a different network. expected 403. got 200 OK, account disabled.

that's bad enough on its own, but it gets worse.

### the filter bypass

there's a `networkId` query parameter on the accounts endpoint. you'd think it would restrict results to that network. it doesn't. the API accepts the parameter but never uses it in the backend query. you get *every* account across *every* network.

![the "wait, what?" moment](https://media.tenor.com/images/confused-wait-meme/tenor.gif)

### mass assignment -- the real deal

this is the critical one. the account update endpoint accepts `networkIds` and `salespointIds` in the request body and *just trusts them*. no server-side validation. I added a victim's network ID to my own account's network list. 200 OK. IDs accepted. now I can access the victim's slips, provider settings, quotes -- everything.

the root cause is simple: those fields aren't stripped or validated against the caller's authorization scope. the backend just... takes whatever you give it.

### unrestricted chief creation

the chief account creation endpoint lets any chief create new chief accounts without restriction. including in *other* networks. I created a new chief account with a victim's network ID in the body. expected 403. actual: 201 Created.

and it gets worse -- you can create accounts *pre-loaded* with cross-network access. the created account inherits whatever network and salespoint IDs you pass in the body. combined with the previous finding, that's full privilege escalation.

### enumeration everywhere

there's an `includeInactive=true` parameter on the accounts endpoint. it returns every account across all networks. full PII -- names, emails, network assignments, roles. same for sales points. that parameter is basically a "disable tenant isolation" flag.

the quotes API returns full customer PII too: names, emails, dates of birth, addresses, vehicle registrations. all of it. across all tenants.

### provider settings

the provider settings endpoint accepts any salespoint ID without checking if the caller has access to that sales point's network. this could potentially expose API keys and other provider credentials.

### no rate limiting

account creation has no rate limiting. I created 5 accounts in rapid succession, all returned 201 Created. no CAPTCHA, no delay, nothing.

### the weird stuff

XSS payloads in name fields cause HTTP 500 errors. the server doesn't sanitize input and crashes on HTML payloads. no stored XSS confirmed, but the 500 error indicates the input is being processed in a way that causes unhandled exceptions.

the email field with NoSQL injection payloads causes request timeouts. standard SQL injection payloads are rejected with validation errors, but NoSQL operators seem to be processed by the database. needs more investigation, but it's suspicious.

## rabbit holes

not everything I tried worked out.

**DELETE endpoints** -- every DELETE endpoint returns 404. test accounts created during testing can't be cleaned up. great for the environment.

**CSRF tokens** -- none found. the API uses Bearer token auth exclusively, which provides some CSRF protection by default.

**Keycloak token exchange** -- supported but requires a service account with exchange permissions. wasn't available.

## chaining it all together

the individual findings are bad enough, but chaining them is where the real damage happens. authenticate as chief, enumerate all networks via the accounts endpoint, escalate via mass assignment with cross-network IDs, access victim data across every resource type, then create a persistent backdoor chief account in the victim network. full read/write access to every tenant on the platform.

and because there's no rate limiting and no DELETE endpoints, you can create persistent backdoor accounts that can't be removed. full control over account lifecycle across all tenants.

basically, the entire security model is broken. any chief account can take over every other tenant on the platform. there's no isolation, no validation, no rate limiting, and no way to clean up after yourself.

![full tenant takeover achieved](https://media.tenor.com/images/hacker-meme/tenor.gif)

## references

- [OWASP -- IDOR](https://owasp.org/www-community/attacks/Insecure_Direct_Object_Reference)
- [OWASP -- Mass Assignment](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/15-Testing_for_Mass_Assignment)
- [Keycloak Admin REST API](https://www.keycloak.org/docs-api/latest/)
- [CWE-639: Authorization Bypass Through User-Controlled Key](https://cwe.mitre.org/data/definitions/639.html)
