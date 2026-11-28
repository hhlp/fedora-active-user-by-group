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
`Sponsor only`. The report includes accounts with no recent activity.
Each entry includes all fields returned by the
[FASJSON v1 user endpoint](https://fasjson.fedoraproject.org/docs/v1/).
The fields visible to your ticket depend on Fedora's profile privacy rules.
The mailing-list check uses the first available FAS email. Bugzilla uses
the dedicated Bugzilla address when available and otherwise uses the first
FAS email. A check that needs an unavailable email is shown as skipped.

Group mode requires a valid Kerberos ticket and accepts the activity
switches `--nokoji`, `--nobodhi`, `--nofedmsg`, `--nolists`, and `--nobz`.
It makes one profile request per account plus requests to the enabled
activity services, so large groups can take time. A failed profile or
activity lookup is displayed in the report and gives the command a
nonzero exit status after it attempts the remaining checks and accounts.
If the sponsor lookup fails, the report continues with the member
roster, marks sponsor status as unknown, and exits with a nonzero status.

To get just the profiles for a group, disable the activity checks:

```sh
python3 fedora_active_user.py --group GROUP \
  --nokoji --nobodhi --nofedmsg --nolists --nobz
```
