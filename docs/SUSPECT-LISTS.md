# Lists of suspects

While it is calm, powgate challenges nobody. So a bot that sends little gets through, such as a
scanner that looks for holes, or one that guesses passwords. There are public lists of
addresses that are known for that. With `suspects`, clients on such a list are challenged at any
time, also while the gate is open for everybody else:

```yaml
suspects:
  lists:
    - { name: drop, file: /etc/powgate/lists/drop.txt }
    - { name: dropv6, file: /etc/powgate/lists/dropv6.txt }
```

powgate brings no lists along and does not download any. It reads files, and notices within a
few seconds when there is a new one. The keys and the format are in
[CONFIG.md](CONFIG.md#suspects). Lists need powgate v0.4.0 or later.

- [What lists are good for](#what-lists-are-good-for)
- [Who is hit besides bots](#who-is-hit-besides-bots)
- [How to keep a list up to date](#how-to-keep-a-list-up-to-date)
- [How to begin](#how-to-begin)
- [Where lists come from](#where-lists-come-from)

## What lists are good for

- **They catch known bots that send little**, which the levels cannot see.
- **They do not replace the levels.** Attackers use fresh addresses, which are on no list yet.
- **They are a reason to ask, not to block.** Addresses change hands, and people share them. So
  a listed client gets a challenge and no more, and may be a visitor like any other.

powgate compares the address of the visitor, as it knows it. So `trusted_proxies` has to be
right. If powgate takes everybody for your CDN, and one of the lists has the address of that,
all of your visitors are challenged.

## Who is hit besides bots

Such lists contain many addresses of cloud providers, where bots are at home, and of access
providers, where thousands of customers can share one address.

- **A person** sees the challenge page for a moment. The browser solves the puzzle and goes on,
  and is asked again when the token has expired (`cookie.ttl`, 30 minutes by default).
- **Everything that cannot solve puzzles gets only `429` or `503` for as long as it is listed:**
  API clients, webhooks, feed readers, monitors and crawlers. If you want them, let them in:
  with a `pass` or `ratelimit` route for what they ask for, or with their addresses in the
  `allowlist`. Both win over the lists. The big search engines publish the address ranges of
  their crawlers: in the `allowlist`, no list can hit them.

## How to keep a list up to date

A list that nobody renews gets worse every day. A small script is enough, here for `cron`:

```sh
#!/bin/sh
# /etc/cron.daily/powgate-lists (executable)
set -eu
mkdir -p /etc/powgate/lists
cd /etc/powgate/lists
for list in drop dropv6; do
    curl --fail --silent --show-error --max-time 300 --output "$list.txt.new" \
        "https://www.spamhaus.org/drop/$list.txt"
    mv "$list.txt.new" "$list.txt"
done
```

- **Download to another name, in the same directory, and then `mv`.** So there is always a
  complete file. With `--fail` and `set -e`, the old one stays if the server answers with an
  error.
- **powgate checks what it gets.** If the new file is no list, for example an error page that
  came with `200`, the old list stays in use, and the log says why.
- **powgate has to be able to read the file.** Files from `mktemp`, for example, only belong to
  the user who made them.
- **With Docker, mount the directory** (`-v /etc/powgate/lists:/etc/powgate/lists:ro`), not the
  single file. `mv` puts another file into the place of the old one, and a container that has
  only the old one mounted never sees it.

With Prometheus, you notice when the script has died. An alert with this condition fires for a
list that is older than three days, and for one that has never been there:

```text
time() - powgate_suspect_list_modified_time_seconds > 3 * 86400
```

## How to begin

It is best to [find the thresholds of the levels](../README.md#observe-first-then-protect)
first, without lists. With lists, `would_refuse` no longer says whether the levels fit, and you
cannot subtract their part exactly, because a client on two lists counts in both.

1. **Try the list without challenging anybody:** with [`mode: observe`](CONFIG.md#mode-observe)
   for some days. If your site is live and in mode `auto` already, consider that this mode
   protects nothing.
2. **Look at who would have been challenged:** `powgate_suspect_requests_total` in `/metrics`,
   or `requests` under `suspects` in `/status`, for each list. `navigation` are requests for
   pages, of bots and of people. `other` is the rest: what a page loads, but also API clients,
   webhooks and feed readers, which you may have to let in first. powgate does not log their
   addresses; the access log of your front proxy has them.
3. **Then change to `auto`, and watch `verified`:** requests from clients on the list who have
   solved a puzzle. Few bots do that, so most of these will be people. If there are many, the
   list hits your visitors, and you may be better off without it.

`suspects.bits` says how hard the puzzle is. The default is that of level 1, which a browser
solves in a moment. More only slows down people: what stops these bots is that they cannot solve
any.

## Where lists come from

Two examples. powgate has nothing to do with either of them. Their terms say what you may do
with the data, so read them first.

- **The DROP lists of Spamhaus:** whole networks that, in its judgement, have been hijacked, or
  are leased by professional spammers and other criminals
  ([IPv4](https://www.spamhaus.org/drop/drop.txt),
  [IPv6](https://www.spamhaus.org/drop/dropv6.txt),
  [terms](https://www.spamhaus.org/drop/terms/)). Do not download them more than once per day.
  JSON files are to replace these text files some day,
  [after an announcement](https://www.spamhaus.org/blocklists/do-not-route-or-peer/). The
  [questions and answers](https://www.spamhaus.org/faqs/do-not-route-or-peer-drop/#how-do-i-convert-the-json-drop-files-to-txt)
  show how to make such a text file from the JSON.
- **The blacklist of AbuseIPDB:** single addresses that others have reported. You get it through
  the [API](https://docs.abuseipdb.com/#blacklist-endpoint), with a key of your own. How many
  addresses you get depends on your plan; look into the
  [terms](https://www.abuseipdb.com/legal) whether your use needs a paid one. This list needs an
  entry in `lists` too, and a script of its own, so that neither download depends on the other:

  ```sh
  #!/bin/sh
  # /etc/cron.daily/powgate-abuse (executable)
  set -eu
  mkdir -p /etc/powgate/lists
  cd /etc/powgate/lists
  # The key file has one line, "Key: ..." with your key. Let nobody else read it.
  curl --fail --silent --show-error --max-time 300 --output abuse.txt.new \
      --header @/etc/powgate/abuseipdb-key --header "Accept: text/plain" \
      https://api.abuseipdb.com/api/v2/blacklist
  mv abuse.txt.new abuse.txt
  ```

Any other list will do as well if it has one address or network per line, also one of your own.
But whoever writes it decides whom your site challenges.
