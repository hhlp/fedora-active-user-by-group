fedora-active-user
==================

Generate a report for a Fedora Account System (FAS) group, one FAS
username, or one email address.

The activity report covers recent Koji builds, Bodhi updates, Bugzilla
activity, messages to Fedora mailing lists, and actions recorded by
Fedmsg via Datagrepper. Email-only reports cover Bugzilla and mailing
lists.

Dependencies
------------

On Fedora, install the Python dependencies and Kerberos tools:

```sh
sudo dnf install python3-koji bodhi-client python3-bugzilla \
  python3-gssapi python3-requests python3-requests-kerberos krb5-workstation
```

For FAS lookups, obtain a Fedora Kerberos ticket:

```sh
kinit YOUR_USERID@FEDORAPROJECT.ORG
```

See the [Fedora Kerberos setup guide](https://fedoraproject.org/wiki/Infrastructure/Kerberos)
for realm configuration and `fkinit`.

Usage
-----

```sh
python3 fedora_active_user.py --group GROUP
python3 fedora_active_user.py --user USERID
python3 fedora_active_user.py --email EMAIL
```

`--group` (or `-g`) reads every page of the member roster and queries
the group's sponsor roster. The header shows both counts. Each account
appears once, with its role marked as `Member`, `Member and sponsor`, or
`Sponsor only`. The profile is shown as labeled text with the username,
account creation, given name, display name, IRC nicknames, locale,
surname, time zone, and email addresses. Empty fields and fields hidden
by Fedora's [profile privacy rules](https://fasjson.fedoraproject.org/docs/v1/)
appear as `—`.

Group mode requires a valid Kerberos ticket and makes one profile
request per account. A failed profile lookup is displayed in the report
and gives the command a nonzero exit status after it attempts the
remaining accounts.
If the sponsor lookup fails, the report continues with the member
roster, marks sponsor status as unknown, and exits with a nonzero status.

Add `--activity` to include the existing activity checks in a group report:

```sh
python3 fedora_active_user.py --group GROUP --activity
```

Use `--nokoji`, `--nobodhi`, `--nofedmsg`, `--nolists`, or `--nobz`
to disable individual activity checks. The mailing-list check uses
the first available FAS email. Bugzilla uses the dedicated Bugzilla
address when available and otherwise uses the first FAS email. A check
that needs an unavailable email is shown as skipped. If an activity
lookup fails, the command attempts the remaining checks and exits with
a nonzero status.
