---
title: "\"SEKAI 2k26\": The EnD"
date: 2026-07-02T16:19:59+01:00
tags: ["sekai26", "write-up", "response splitting", "web", "xsleak"]
image: ./end.png
author: "hxuu"
showToc: true
TocOpen: false
draft: false
hidemeta: false
comments: false
description: "..."
summary: "Splice two safe sanitizer outputs into a static malicious file via Linux write() i_size semantics."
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

"Solved.", teammate texted. You could see the shimmering aura flowing through my
body as I jumped off my desk. It was time for the next web challenge of Sekai.

This one took the most time, and taught me how to check for the chromium version
my puppeteer bot is using.

TL;DR: ...

Enjoy!

## 1. Challenge description

<video
  controls
  autoplay
  loop
  muted
  playsinline
  style="max-width: 100%; border-radius: 8px;">
  <source src="/videos/end.mp4" type="video/mp4">
  Your browser does not support the video tag. Video about me proxying https://example.com
</video>

The challenge is a *safe* browsing service --although not so safe as you'll see. You proxy
different websites through the challenge web app, and the latter returns the content
with CSP applied.

![csp application tab](../images/)

Internally exists a flag service requiring a query param key to be accessed:

```foo
// code of flag giving service
```

The key exists in an admin page only the bot can access, further more, the service
only accepts localhost as a hostname (+ its docker name, but we're told everything is located
on localhost from the admin POV), so we have to either proxy the flag service (assuming we have the key),
or exfiltrate the flag through the bot.

// video of me trying to proxy the flag service.

The first method fails. If we check the handout, we find a MASSIVE code base that I was not
ready to statically analyze, thus, only looked at to answer questions.

The first question I had was "Why can't I proxy the flag service", turns out, the proxy
enforces external destinations. Here is the code:

// code of privateIP and publicHostnames

---

We now know our goal, first:

1. we get the API_KEY used as query param for the flag service, then
2. from a cross-origin exfiltrate the flag.

Because we can't read the response due to SOP, we must find an oracle and exfiltrate
the flag using an [xsleak].

## 2. Getting the API_KEY

Before we ever dream of contacting the flag service, we need to read the API_KEY first:

```html
// html of admin.html
```

As you can see, the key is written to the DOM. If we can trigger XSS, we can get the flag. Let's try
a simple `<script>alert(1)</script>` shows the following:

// CSP console blocking

Damn CSP. We have to bypass it.

### Initial Recon

I spent around an hour here trying to bypass the following CSP:

```
//CSP
```

the only way we get script execution is if we src='/xss' on the same Origin, because
we're a proxying service, we can add a /xss.js endpoint to our *external* attack server
and watch what happens:

// image showing CL=0

Content-Length 0 ? I remember putting a payload for sure. Why is this happening?

### sec-fetch-dest

When resources are fetched across the web, the browser sends a header to indicate
the destination of a given response. The request originating from a script src
include a sec-fetch-dest equal to 'script'. grepping for script shows the following:

```foo
// showing how content-length is set to 0
```

The dev sets our content-length to 0 so when chrome consumes the data in the socket
and sees CL = 0, it stops at the headers and dismisses the body. Clever trick I have to say.

Zooming in though, the body is still sent with the headers.

Can we force chromium to use our body EVEN IF CL is equal to zero?

### Chromium's Socket pooling

I like to start where our knowledge ends, after all, true knowledge is to know the extent of one's ignorance.
We know that data is pushed to chrome's socket, and that chrome only reads up to
and including the end of headers. What happens if no body was indeed sent and end
of headers marked the end of our response?

Well, turns out chrome changes the state of our socket to idle, it doesn't kill it --at least
not before a 300 seconds timeout, but keeps it in hopes that other requests to
the servers are made.

More concretely: Chrome spins up to 6 simulatunous connections --hence sockets
for a given origin, any request after that uses an idle socket to improve performance.

Let's test that.

```js
// script of 7 connections server.js
```

I used the following script to mimic what the proxy does: 7 connections, 6 of which
should open new sockets, and the 7th (67 hahaa~~~) reusing one from the 6.

I captured traffic using [chrome://net-export]() --a small utility to log chromiums network
stack at interesting points, and visualized the output using netlog view.

// show picture of sockets created (6 sockets for 127.0.0.1)

As you can see, 6 sockets are created in total for our localhost lab connection. If
we zoom in a little and filter for POOL_REUSED_SOCKET..., we'll see the following

// picture of request reusing a socket.

> The screenshot shows two requests reusing a socket, because the loading of
> the page creates a socket, and due to how effecient chrome is, it reuses that socket
> for the first script load. Everything after that is expected though.

Awesome! We proved sockets are reused. We can now consume stale data left in the idle
socket to act as a response for the 7th request. Instead of writing an empty body,
I changed how the script looks to write an HTTP response on every socket:

```js
// the change
```

the sleep() there exists because chrome knows that stale socket data is not a good idea.
If the socket has CL=0 and immediately after hsa a body, it changes its state to be 'dirty'
and opens new connections for the 7th request. That's why we add a slight delay,
just enough for chromium to trust no data exists, but fast enough to avoid the socket timeout.

// show the alert(1)

Lesgooo~ We got XSS!

One note though if you check our source is that we're flushing headers first, waiting
a moment, then sending our body. Express (the framework used to write the proxy) doesn't do
that by default. Instead, it buffers the headers and body and sends them both at the same time,
to flush the headers, we introduced the 'Expect' request header.

You might be wondering why we're adding a request header in a response? Well, nodejs
abstracts both to the same [outgoing message]() object.

// Show the alert with API_KEY.

## 3. Exfiltrating the flag

This is where I spent the most time. On one hand, I hand no XSS sink to exfiltrate
the flag with, and on the other hand, any cross-origin request returned an *opaque* response:
A response that I can't inspect for headers, body, etc.

It was clear I needed some sort of oracle. The only oracle was that sending a q query
param that is not the prefix of the flag would return a smaller response than
if q was indeed a prefix.

If we can somehow leak the opaque response size, we get the flag.

// screenshot of the first fetch issue.

Interesting.. there is a whole [issue]() about this. I encourage you to read it
as it's an excellent report, but basically, we all know that HTTP is a stateless protocol,
meaning that requests are unrelated to one another. If you want to upload or download a huge
file for example, you would use *range* requests, a fancy term for including a header to indicate
to the server which bytes do you want (0-N, N-M, etc).

The report mentions that audio tags if handed a fake first response with bytes=0-N --i.e,
I gave you 0 through N bytes, the browser will send a second request asking for the next N-M bytes,
here, if the server supports range requests, 2 things can happen:

1. The size of response is less than M bytes in which case 416 status code is sent.
2. The size of response is great than M bytes in which case 206 status.

Both responses are opaque because they're sent cross-origin, the bug though is that if this response
is served to requests without the *range* header, chromium will trigger an error for 216, but NOT for 416,
effectively an oracle!

## 4. Exploitation

The issue hands the PoC to perform the leak already, it basically creates a service
worker that intercepts the first audio range request. For the second request, it clones
the response and serves it to a benign css resource fetch that didn't originally have a range header.

#### solve.py

I edited the oracle script to brute force the flag character by character and for each
checking if the size is 44 (a valid prefix) or 15 (invalid prefix) using the CVE above.

```py
// changed index.html
```

Assuming we have the API_KEY from the first response splitting step, we can host this
on our origin and deliver the exploit easily. It should be noted that chrome blocks
service worker registration on HTTP non-localhost origins, thankfully, the author included
our origin in the safe list using `--unsafely-treat-insecure-origin-as-secure` flag.

I wanna give credit where credit is due, to the author for putting forward this excellent
automated [solver](), study it to get the working implementation details for the challenge.
I wanted to focus more on theory and intution not to repeat what other security researchers have done :)

After all the set and done, the flag is: `SEKAI{...}`

## 5. Key Takeaways

...

## 6. References

...
