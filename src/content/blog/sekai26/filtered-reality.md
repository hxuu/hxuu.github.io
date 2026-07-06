---
title: "\"SEKAI 2k26\": ..."
date: 2026-07-06T17:09:53+01:00
tags: ["sekai26", "write-up", "web"]
image: ./filtered-reality.png
author: "hxuu"
showToc: true
TocOpen: false
draft: false
hidemeta: false
comments: false
description: "..."
summary: "..."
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

Initially, I didn't wanto to write this writeup. Part of the reason was the sheer
complexity and multi-stepness of it that would require me to certainly edit my writing
multiple times, but I figured this was only an excuse for not sharing what I've learned
in the last couple days. This one definitely featured the longest chain I've dealt with
in a while.

**TL;DR:** ....

Enjoy!

## 1. Challenge description

<video
  controls
  autoplay
  loop
  muted
  playsinline
  style="max-width: 100%; border-radius: 8px;">
  <source src="/videos/filtered-reality.mp4" type="video/mp4">
  Your browser does not support the video tag. Video of me interacting with the application on port 4000
</video>

The app is one of these applications that stored recrods in a given database for later use.
Since the record features a "citation source"; i.e. where it came from, I guessed
my input is visited somehow by the admin and so I spammed every field with links
to my webhook and waited for a callback.

1min, then 10, then 20 went by.. Nothing.

Having the source, I tried to take a look, but man was I met with a pile of 9 directories, 21 files to audit.
I said to myself: "I ain't reading all that.. not today sir."

The trick with these challenges is that they're overwhelming to look at. I decided
to be more methodical and went to the source base with questions to answer. The first
of which was: "Where is the flag?"

*flag location*

// code of flag

The flag is in a "keeper" unix socket. You talk to that socket, if you meet some criteria (which
we'll cover later), the flag is given to you, otherwise it's not.

Figuring this sink was far away from me, I needed a way to trace it back to a source.
That would've been easy if the flag sink was just some endpoint I needed to access
in the same front facing service, but since it's a whole different service, I decided
to shift the focus and trace where my input lands.

The next question as you guessed was: "Where does my input land? And how does it interact with the environment?"

I spun an opencode session. asked it to analyze the code and answer my question and this was
the response:

// opencode response regarding: "Where does my input land? And how does it interact with the environment?"

> I want to give an authentic story of how I solved this challenge. I relied heavily
> on building hypotheses from AI responses and validating them on my own. While
> AI is non-deterministic, it's darn good at auditing code, and that's how I used it here.

Turns out there are MANY ways my input could be retrieved, We are interested in those
giving us RCE (remember, the flag is behind a unix socket). That's why, the bot was
a juicy attack surface. It drained a queue of records at a time interval.
If we can register my record in the queue, there's a good chance I can abuse some
admin privileges to my advantange.

Until then though, I'm only worrying about how to register a record.

## 2. Registering a record for the bot

The app was a wordpress application. If you haven't already, I recommend to read
my CVE writeup about wordpress to understand how wordpress works, but at a high level,
you send a request with a path that lands you in a php file, that php file will then
run and give a response.

Different actions required different privileges, and the actions we were interested
in was behind the following check:

// code for get_current_screen() check

If the current page we're trying to visit is 'top_....', then a nonce is given back,
any other page though doesn't hand that nonce. We need the nonce to perfom the record registering
action.

You might ask: "Why not visit that top... page directly?", well, I'd love to,
but wordpress wouldn't let us to, and because the bot only visits registered record,
we fall into a chicken-egg problem.

"Is there a way we can bypass this check?", I thought.

Certainly, the gate between us and the nonce is only this check, if we can somehow
circumvent it, we would get that nonce, and throughout my CTF career, I tried bypassing
equality for the duration of a whole CTF, so I ain't stopping just cuz I saw something
that looks safe. We need to verify whether it's ACTUALLY safe.

That's when I opened a debuger.

> Of course, I asked opencode to set the debugger for me, if you're unfamiliar,
> you can look for wordfence's wordpress bug bounty github repo having a ready to use setup
> for you, because I had some experience with wordpress, the tools were already on me.

---

Before I jump into vscode and show you the result of my step debugging, it's useful
to read wp core's soure for the functions we're trying to debug, these are namely:

1. get_current_screen(): seen in the Ajax handler.
2. set_current_screen(): I figured there is a set variant for sure :)

Reading these two showed that get_current_screen was only a getter for the WP_SCREEN
class object. The setter however, took an optional hook_name string and set
the screen->id (what we're interested in) to the global version.

// code for set_current_screen()

I grepped for hook_name and saw it in a single place:

// code for when hook_name is set.

pagenow is our target, and from the name of it, I knew it meant the page we're
currently trying to accessed. Let's grep for that once again:

// code for pagenow regex stuff

Regex sweet regex~ How many times have we heard of devs getting regex wrong..

---

While I wasn't in a mood to statically read the regex, I set a breakpoint there
and observed how changing the URL path triggered different behaviors, here is what I learned:

1. If you request /wp-admin/index.php/anything_here.. you would still fall into the index page.
2. If you add a %0A on the other hand, like /wp-admin/index.php/anything%0A/wp-admin/foo.php, something
interesting happens:

// picture of debugger at that step of regex showing foo.php
// picture of get_current_screen() showing foo

get_current_screen() shows foo! But:

// picture of page landed on

The index.php is STILL served, NO ERRORS!!

It turns out, apache's mod_php is the one responsible for this behavior. It takes index.php
and lands us there, but hands wp the complete path with the %0A included and decoded. When
wordpress sees the full path and runs the regex, it takes the last /wp-admin/foo.php
instead of the first, effectively spoofing the screen id to whatever we like.

Time to get the nonce~

// curl command to get the nonce.

## 3. Getting RCE

Now that we can register records. Let's move to the next step. Let's check the bot code:

// bot code.

The bot logs into wordpress as an admin and drains the queue to visit our record using `/?render=<foo>`,
when we try rendering a record of our own, we observe two things:

1. One is the CSP of the page:

// screenshot of CSP

2. The second one is this weird error in the console:

// error of SXG

Signed HTTP Exchanges, aka SXGs are part of the web packaging standard. The idea is
that if you're a content distributor (as any website is on the net) and you want
to delegate the process of serving visitors to third parties (CDNs, etc.), you can
package a request/response pair and sign it for authenticity so that visitors
are given your file for the browser to consume and verify to get the response to given URLs.

At first, this gave flashback's to SECCON's broken-challenge featuring the famous CrossSXG attack.
However, we're not dealing with certs per se in this case, so I looked into other parts of
the spec for the hint, and here's what I found:

1. The CSP is tight, but doesn't contain the navigate-to directive which means
we can redirect to our attacker server through a SXG.

Why SXG and not something else? It's because ....

2. There's a field in SXGs called the fallbackUrl, which, in case verification failed,
the browser goes and fetches the resources from that URL instead.

All we have to do is to craft an SXG with the requirements above, and create
a record that redirects to our server to get.. What again?

The goal isn't to get XSS, after all that leads us nowhere. The goal is to get RCE.
Learning my lesson from the previous challenge. I checked the version of chrome used
in this challenge.

// screenshot of chromiums version used from puppeteer

a little old, don't you think? Let's see if we can find any CVE

// screenshot of the chromium issue in a google search

As the last challenge, there's an [issue] about this, unlike the scope though, the exploitaiton
featured v8, something I'm not really familiar with.

### WASM Universal type confusion

When I read the issue, it sounded like giberrish, I guess that's what happens when you
only care about one category and neglect the rest for some time. I knew pwn's basics,
but not at this level. So the thing I did was: Get rid of my skill issues.

WASM stands for web assmebly, a more performant Javascript if you will. You can define
types that hold references to structs or functions in a heap memory inside v8, for performance
reasons, you can only register up to 1 million types.

The chromium bug was a limit overrun of the 1 million types. With the introduction
of iso-recursive types, which is a fancy word for types that reference each other in a given
section, the check for the 1 million types is done to those recursive types, AND to the standalone
types, but not together. It means that a recursive section with 1 million types followed
by a standalone type will overflow the indices given to each type. Instead of a 0 to 1 million - 1
index, the last type would have an index of 1 million.

Okay, and?

Well, it turns out that indices starting from 1 million are reserved to builtin heap types
which are used for more serious operations like creating JSObjects and stuff. I'm not
gonna go into details (and frankly I can't lol), and only say that having this type
confusion allows you to have read and write primitives on the memory, something
that automagically (kudos to my pwn friends, pwn is crazy) grants us RCE in v8's sandbox.

Sandbox? So we need to escape the sandbox too!?

Nope~ The author was kind enough to run chrome with `--no-sandbox`, so any code that we
run, runs with the same privileges as the user www-data running the bot.

// line of --no-sandbox in the bot.

Awesome, let's download the PoC, and generate a new shellcode that triggers a calc.

// video of me pwning chrome and showing calc

Piiii~ We got RCE!! I might consider switching to browser exploitation, this shit's cool fr.

## 3. Getting the flag

Now that we have RCE, we can just craft shellcode that reads the flag right?

Not so fast. The flag service is as follows:

// code for flag service.

We need to present a valid signature to get the flag. It implemented a message
authentication code to make sure it only hashes text that doesn't include "give_me_flag"
or anything like that. It signs "benign" text and expect a valid signature
to come only from those who know the hash secret used.

Can we leak the secret? The answer is No. But we don't need to.

This is a classic case of a length extension attack. If an app gives you a MAC(secret | data),
then you can generate a valid MAC for (secret | data | padding | give_flag), because the app
looks for those claims anywhere, we can easily get the flag through this attack.

### solve.py

I'm not giving any concrete exploit code, because the focus is to present intution,
and not repeat what others have discussed. For completeness sake though, the author
shared an automated solve script that you can study and learn from. Instead
of chrome's nday, he used POP Chains which I have a writeup about [here](/blog/alpacahack/resume-maker/)

// code for the solve.

My solutions follow's [foo's]() route, I highly recommend you read discord's chat.
It's goldmine for real.

Running the exploit gives us the flag.

![trimuph GIF](...)

## 5. Key Takeaways

## 6. References

https://en.wikipedia.org/wiki/Length_extension_attack
https://pwn.college/quarterly-quiz/v8-exploitation/
https://www.bordergate.co.uk/linux-x64-reverse-shellcode/
https://issues.chromium.org/issues/381696874
https://nginx101.com/directives/sxg_fallback_host/
