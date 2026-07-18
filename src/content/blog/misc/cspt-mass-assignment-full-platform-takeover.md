---
title: "CSPT + Mass Assignment = Full Platform Takeover"
date: 2026-07-15T18:00:00+01:00
tags: ["idor", "privilege-escalation", "mass-assignment", "multi-tenant", "cspt", "keycloak", "angular"]
image: ../cloud/abstract.png
author: "hxuu"
showToc: true
TocOpen: false
draft: true
hidemeta: false
comments: false
description: "A chain of CSPT, mass assignment, and IDOR bugs in a multi-tenant partner portal that let any chief account take over every tenant."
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

a multi-tenant partner portal. it was a private bounty program, and they gave me three test accounts: a chief, a manager, and a seller.

the hierarchy is simple: chiefs own networks, managers operate sales points within those networks, and sellers are front-line agents. all four accounts share a primary network. there's a second network for testing cross-tenant access. the goal was to find out if tenant isolation actually works.

> Spoiler: it doesn't.

## initial recon

fingerprinting the SPA was straightforward. the page source gives away the framework, and downloading the main bundle revealed the auth library, observability tooling, and UI components.

the config file was sitting right there at `/assets/config/config.json`. not much to hide. the gateway proxies 36+ microservices. the JWT's `allowed-origins` field reveals the full service catalog -- partner, contracts, customers, data, file, payment services are reachable. internal-only services like broker, signature, claims, fraud are not directly accessible.

downloading and beautifying the JS bundles revealed the full Angular route tree. lazy-loaded chunks contain the actual route definitions -- dashboard, contracts, quotes, documents, slips, and subscription routes for different product types.

two dynamic route parameters caught my eye: `:quoteId` in `/home/quotes/:quoteId` and `:id` in `/home/contracts/:id`. both are accessed via Angular's `paramMap.get()`. that's where things get interesting.

## the findings

here's where things get fun. I started testing basic API calls and the whole tenant isolation model fell apart.

### cspt -- cross-service data access via url param decoding

Angular's `paramMap.get()` runs `decodeURIComponent()` on the URL segment. Angular's segment-matching regex doesn't treat `%2F` as special, so the route match succeeds before the decode even happens. this means `%2F` in the URL is decoded to `/` by the time app code reads it.

the contract service builds API URLs by interpolating the decoded parameter. the route resolver feeds the decoded param directly into the service. the full chain: user navigates to a crafted URL with `%2F` encoded traversal, Angular router matches the route, `paramMap.get()` decodes `%2F` to `/`, the service constructs an API URL with the decoded value, the browser resolves `../` in the absolute URL, and the request hits a completely different API endpoint.

both the quotes and contracts routes return HTTP 200 with all accounts across all networks, 100% identical to direct API access.

the root cause is simple: Angular decodes `%2F` in path params, the decoded value is interpolated into a relative API URL without sanitization, the browser resolves `../` before the request is sent, and the API gateway trusts the path. this allows an attacker to reach **any endpoint** in the partner API from the frontend, bypassing any route guards. while the user needs to click a crafted link (user interaction required), the attack is same-origin and requires no CORS bypass.

### mass assignment -- the real deal

this is the critical one. the account update endpoint accepts `networkIds` and `salespointIds` in the request body and *just trusts them*. no server-side validation checks that these values belong to the authenticated user's network.

I added a victim's network ID to my own account's network list. the API returned the updated account with both networks. fields like `role`, `isReadOnly`, `hasExtendedAccess` are silently ignored (good -- partial protection). but the multi-tenant isolation fields are not protected.

after mass-assigning cross-network IDs, I could access billing slips from the target network. full provider configuration too. that's real cross-network data access.

![wait, that actually worked?](https://media.tenor.com/images/confused-wait-meme/tenor.gif)

but it gets worse. the chief and seller account creation endpoints both accept `networkIds` and `salespointIds` in the request body. an attacker can create accounts pre-populated with cross-network access. the created account has both networks in `networkIds`. these accounts persist beyond the session. combined with the previous finding, that's full privilege escalation with persistence.

### cross-network idor -- account state modification

the account update endpoint with `{"state":"INACTIVE"}` deactivates users in other networks. I successfully deactivated a user in the secondary network from the primary network. reverted immediately after verification, obviously.

### the networkId filter that doesn't filter

the accounts endpoint with a `networkId` filter returns all accounts regardless of the filter value. the `salespointId` and `role` filters work correctly -- only `networkId` is broken. the `includeInactive=true` parameter is basically a "disable tenant isolation" flag.

### enumeration everywhere

the accounts endpoint returns every account across all networks. full PII -- names, emails, network assignments, roles. same with sales points. the quotes API returns full customer PII: names, emails, dates of birth, addresses, vehicle registrations. all of it. across all tenants.

### no rate limiting

5 accounts created in rapid succession -- all returned HTTP 201. no throttling, no CAPTCHA, no delay. combined with the mass assignment finding, you can mass-provision backdoor accounts across every network.

### xss payloads -> http 500

injecting XSS payloads in name fields causes HTTP 500. the server doesn't sanitize input and crashes instead of returning a validation error. accounts are not created (no stored XSS), but this is a potential DoS vector.

## rabbit holes

not everything I tried worked out.

**searching for `ActivatedRoute` and `paramMap` in the main bundle** -- returned no results. the issue was that these patterns are in the lazy-loaded chunks, not the main bundle. Angular's code splitting puts route resolvers in feature modules. wasted hours on this one.

**regex syntax errors with ripgrep** -- searching for patterns with unescaped parentheses caused parse errors. the fix was to escape parentheses or use simpler patterns.

**looking for the route constants** -- the route path definitions reference obfuscated constant objects. initial searches found nothing because the variable names are minified. found the actual route strings by searching for literal route segments in the HTML templates and tracing back.

**provider-settings read access** -- the program brief explicitly states this resource is non-restricted for read access by design. correctly excluded from the submission.

## chaining it all together

the individual findings are bad enough, but chaining them is where the real damage happens. craft a CSPT link targeting a dynamic route with a traversal payload, victim clicks the link and the frontend sends a request to a completely different API endpoint, enumerate all networks and sales points, mass-assign cross-network IDs, access victim data across every resource type, then create a persistent backdoor chief account in the victim network. full read/write access to every tenant on the platform.

and because there's no rate limiting and no DELETE endpoints, you can create persistent backdoor accounts that can't be removed. full control over account lifecycle across all tenants.

basically, the entire security model is broken. any chief account can take over every other tenant on the platform. there's no isolation, no validation, no rate limiting, and no way to clean up after yourself.

![full tenant takeover achieved](https://media.tenor.com/images/hacker-meme/tenor.gif)

## references

- [OWASP -- IDOR](https://owasp.org/www-community/attacks/Insecure_Direct_Object_Reference)
- [OWASP -- Mass Assignment](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/15-Testing_for_Mass_Assignment)
- [Keycloak Admin REST API](https://www.keycloak.org/docs-api/latest/)
- [CWE-639: Authorization Bypass Through User-Controlled Key](https://cwe.mitre.org/data/definitions/639.html)
- [CWE-915: Improperly Controlled Modification of Dynamically-Determined Object Attributes](https://cwe.mitre.org/data/definitions/915.html)
