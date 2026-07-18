---
title: "Auth/Authz Deep Dive -- Partner Portal"
date: 2026-07-15T16:45:15+01:00

tags: ["bug-bounty", "write-up", "auth", "access-control"]
image: ../cloud/abstract.png
author: "hxuu"
showToc: true
TocOpen: false
draft: true
hidemeta: false
comments: false
description: "I spent a while poking at a Keycloak-protected partner portal and found some interesting auth/authz bugs. Mass assignment, cross-network privilege escalation, and a path normalization quirk that bypasses the WAF."
summary: ""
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

## keycloak assessment

the partner portal uses Keycloak for auth. I started by enumerating what's reachable. four realms found: `partners`, `public`, `dashboard`, `master`. the master realm was blocked by WAF. admin console and admin REST API both returned 403. client registration was a dead endpoint on all realms. ROPC grant was blocked for the partner client. JWT signature validation was working -- alg:none and HS256 key confusion attacks were both rejected. open redirect payloads were all rejected. audience restriction was enforced. CORS was properly locked down.

the good stuff: RS256 asymmetric signing, self-signed cert, PKCE support, nine grant types including token-exchange and CIBA.

## the findings

### `hasExtendedAccess` -- privilege escalation on account creation

this one is medium-high. the chief and seller account creation endpoints accept `hasExtendedAccess: true`. the interesting part: this field is **ignored on PATCH** (can't modify existing accounts) but **accepted on POST**. a chief can create seller accounts with elevated access.

I created a seller account with `hasExtendedAccess: true`. it persisted in the database. the field isn't modifiable via PATCH on existing accounts (silently ignored), so the only way to set it is during creation. kinda wild that it just... accepts it.

### cross-network account creation with `hasExtendedAccess`

this is the critical one. combining mass assignment with cross-network access: create a chief in another network with `hasExtendedAccess: true`. HTTP 201. the account had the target network in `networkIds`, the target sales point in `salespointIds`, and `hasExtendedAccess: true`. there was even a data inconsistency -- the salespoint's parent ID pointed back to the attacker's network.

![gif of someone looking at a terminal with a "wait, that actually worked?" face](https://media.giphy.com/media/l3q2K5jinAlChoCLS/giphy.gif)

a persistent cross-network chief account with elevated privileges. it sits in the database and can be used for ongoing access. not bad for a POST request.

### API gateway path normalization

this one is medium severity but interesting from a WAF bypass perspective. the API gateway accepts non-standard path variations. mixed case works. double slashes work. triple slashes work. dots in the middle work. case-insensitive service names, version numbers, and endpoints all work.

WAF rules that rely on case-sensitive path matching or path normalization can be bypassed. an attacker can use all-caps paths to evade signature-based WAF rules. simple but effective.

### race condition on PATCH

low severity, but worth noting. 5 concurrent PATCH requests to the same account -- all succeed, last write wins. no ETag or optimistic locking.

### information disclosure

low stuff. the health endpoint leaks internal service status. and error messages reveal the MongoDB backend. nothing groundbreaking but it's there.

## what's still secure

admin role creation is blocked. network, sales point, and provider settings creation are all 403. PATCH on sales points is blocked. DELETE endpoints don't exist. JWT signature validation works. CORS is properly locked. SSRF is blocked. SQL and NoSQL injection are blocked.

## rabbit holes

a few things I didn't get to that could yield more findings. seller and manager tokens -- only tested with the chief token, different roles might have different JWT claims that could be manipulated. token exchange grant -- the endpoint exists and returns "Invalid token" instead of "unsupported_grant_type", which suggests it could work with proper configuration. NoSQL injection -- earlier test timed out, needs further investigation. and the old Keycloak account UI is accessible but the new REST API requires proper session auth.

## references

- [OWASP -- IDOR](https://owasp.org/www-community/attacks/Insecure_Direct_Object_Reference)
- [OWASP -- Mass Assignment](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/15-Testing_for_Mass_Assignment)
- [Keycloak Admin REST API](https://www.keycloak.org/docs-api/latest/)
- [CWE-639: Authorization Bypass Through User-Controlled Key](https://cwe.mitre.org/data/definitions/639.html)
