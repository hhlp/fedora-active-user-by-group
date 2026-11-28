#!/usr/bin/python3

#    This program is free software; you can redistribute it and/or modify
#    it under the terms of the GNU General Public License as published by
#    the Free Software Foundation; either version 2 of the License, or
#    (at your option) any later version.
#
#    This program is distributed in the hope that it will be useful,
#    but WITHOUT ANY WARRANTY; without even the implied warranty of
#    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
#    GNU General Public License for more details.
#
#    You should have received a copy of the GNU General Public License along
#    with this program; if not, see <https://www.gnu.org/licenses/>.

"""
This program performs a number of check to have an educated guess as to
whether someone can be consider as 'active' or not within the fedora
project.
"""

import argparse
import logging
import shutil
import sys
import xmlrpc.client

from datetime import datetime
from urllib.parse import quote

import koji
import gssapi
import requests

from bodhi.client.bindings import BodhiClient
from bugzilla import Bugzilla
from requests_kerberos import HTTPKerberosAuth


# Initial simple logging stuff
logging.basicConfig()
log = logging.getLogger("active-user")

terminal_columns = shutil.get_terminal_size().columns
FASJSON_URL = "https://fasjson.fedoraproject.org/v1"
FASJSON_PAGE_SIZE = 40
REQUEST_TIMEOUT = 30
GROUP_PROFILE_FIELDS = (
    ("creation", "Account created"),
    ("givenname", "Given name"),
    ("human_name", "Display name"),
    ("ircnicks", "IRC nicknames"),
    ("locale", "Locale"),
    ("surname", "Surname"),
    ("timezone", "Time zone"),
    ("emails", "Emails"),
)


class FasError(Exception):
    """A FASJSON request failed or returned an unexpected response."""


def print_info_with_time(info, time):
    """ Print information followed by time. Output cut to the terminal's width.
    """
    time = datetime.fromtimestamp(int(time)).strftime('%F')
    print(f"   {time} {info[:terminal_columns - 15]}")


def parse_timestamp(timestamp_str, timeformat="%Y%m%dT%H:%M:%S"):
    """Parse timestamp string to Unix timestamp.

    :arg timestamp_str: Timestamp string in format "YYYYMMDDTHH:MM:SS"
    :arg timeformat: Alternative time format string
    :returns: Unix timestamp as float
    """
    return datetime.strptime(timestamp_str, timeformat).timestamp()


def has_valid_kerberos_ticket():
    """ Check validity of Kerberos ticket
    """
    log.debug("Checking validity of Kerberos ticket")
    try:
        # Attempt to acquire default client credentials
        # usage='initiate' means we want to use the ticket
        # to log into something
        creds = gssapi.Credentials(usage='initiate')

        # We need to use it to catch exception if ticket expired
        if creds.name:
            return True
    except gssapi.raw.exceptions.MissingCredentialsError:
        print("No Kerberos ticket found. Please run fkinit.")
    except gssapi.raw.exceptions.ExpiredCredentialsError:
        print("Your Kerberos ticket has expired. Please run fkinit.")
    except Exception as e:
        print(f"An error occurred checking Kerberos: {e}")

    return False


def fetch_json(url):
    """ Fetch given URL, returns JSON data
    """
    log.debug("Fetching %s", url)

    try:
        response = requests.get(url, timeout=REQUEST_TIMEOUT)
        response.raise_for_status()
        return response.json()
    except requests.RequestException as err:
        log.error(f"Failed to fetch {url}: {err}")
        return False


def _fetch_fas(session, path, *, params=None, fields=()):
    log.debug("Querying FASJSON for %s", path)
    headers = {"X-Fields": "{" + ",".join(fields) + "}"} if fields else None
    try:
        response = session.get(f"{FASJSON_URL}/{path}", params=params, headers=headers,
                               timeout=REQUEST_TIMEOUT)
        response.raise_for_status()
        data = response.json()
    except requests.RequestException as exc:
        raise FasError(f"{path}: {exc}") from exc
    if not isinstance(data, dict) or "result" not in data:
        raise FasError(f"{path}: missing result in FASJSON response")
    return data


def _get_fas_info(session, username, *, fields=()):
    """Retrieve the requested profile fields exposed by FASJSON."""
    path = f"users/{quote(username, safe='')}/"
    profile = _fetch_fas(session, path, fields=fields)["result"]
    if not isinstance(profile, dict) or not profile.get("username"):
        raise FasError(f"{path}: unexpected user profile")
    return profile


def _roster_usernames(results, source):
    if not isinstance(results, list):
        raise FasError(f"{source}: expected a list")
    usernames = set()
    for entry in results:
        username = entry.get("username") if isinstance(entry, dict) else None
        if not isinstance(username, str) or not username:
            raise FasError(f"{source}: missing username")
        usernames.add(username)
    return usernames


def _get_group_members(session, group):
    """Collect unique usernames from every page of the group roster."""
    path = f"groups/{quote(group, safe='')}/members/"
    members = set()
    page_number = 1

    while True:
        data = _fetch_fas(session, path, params={
            "page_number": page_number,
            "page_size": FASJSON_PAGE_SIZE,
        })
        results = data["result"]
        members.update(_roster_usernames(results, f"{path} page {page_number}"))

        page = data.get("page")
        if page is None and page_number == 1 and len(results) < FASJSON_PAGE_SIZE:
            return members
        if not isinstance(page, dict) or page.get("page_number") != page_number:
            raise FasError(f"{path}: missing or invalid pagination on page {page_number}")
        total_pages = page.get("total_pages")
        if type(total_pages) is not int or total_pages < 0:
            raise FasError(f"{path}: invalid total_pages on page {page_number}")
        if not results and page_number < total_pages:
            raise FasError(f"{path}: empty page {page_number} before the end")
        if page_number >= total_pages:
            return members
        page_number += 1


def _get_group_sponsors(session, group):
    """Collect unique usernames from the group's unpaginated sponsor roster."""
    path = f"groups/{quote(group, safe='')}/sponsors/"
    return _roster_usernames(_fetch_fas(session, path)["result"], path)


def _get_koji_history(username):
    """
    Print the last builds made by this user in koji.
    :arg username, the fas username whose history is investigated.
    """
    kojiclient = koji.ClientSession('https://koji.fedoraproject.org/kojihub')

    print()
    print('Last action on koji:')
    log.debug(f'Search last history element in koji for {username}')

    try:
        user_data = kojiclient.getUser(username)

        if not user_data:
            print(f"User {username} not found.")
            return

        builds = kojiclient.listBuilds(userID=user_data["id"], state=1,
                                       queryOpts={"limit": 10, "order":
                                                  "-build_id"})

        if builds:
            for build in builds:
                print_info_with_time(f"built {build["nvr"]}",
                                     build["creation_ts"])
        else:
            print("   No activity found on koji")

    except koji.GenericError as e:
        log.error(f"Koji error for user {username}: {e}")
        print("   Error querying Koji")
        return False


def _get_bodhi_history(username):
    """ Print the last action performed on bodhi by the given FAS user.

    :arg username, the fas username whose action is searched.
    """
    bodhiclient = BodhiClient("https://bodhi.fedoraproject.org/")

    print()
    print('Last package updates on bodhi:')
    log.debug(f'Querying Bodhi for user: {username}')

    data = bodhiclient.query(user=username, desc=True)

    if data['total'] == 0:
        print("   No activity found on Bodhi")
        return

    for update in data['updates']:
        update_time = parse_timestamp(update['date_submitted'],
                                      "%Y-%m-%d %H:%M:%S")
        print_info_with_time(update["title"], update_time)


def _get_fedmsg_history(username):
    """ Using datagrepper, returns the last 10 actions of the user
    according to his/her username over the last year.

    :arg username, the fas username whose action is searched.
    """
    print()
    print('Last actions performed according to fedmsg:')
    log.debug(f'Searching datagrepper for the action of {username}')
    url = 'https://apps.fedoraproject.org/datagrepper/raw'\
        f'?user={username}&order=desc&delta={365 * 24 * 60 * 60}'\
        '&meta=subtitle&rows_per_page=10'

    data = fetch_json(url)

    if not data:
        print("   Error querying Fedmsg")
        return False

    for entry in data['raw_messages']:
        print_info_with_time(entry['meta']['subtitle'],
                             int(entry['timestamp']))
        if 'meetbot' in entry['topic']:
            done = False
            if username in entry['msg']['chairs']:
                print_info_with_time(f"{username} chaired", entry["timestamp"])
                done = True

            for a in entry['msg']['attendees']:
                if username == a["name"]:
                    print_info_with_time(f"{username} participated",
                                         entry["timestamp"])
                    done = True

            if not done:
                # datagrepper returned this message for our user, but the user
                # doesn't appear in the message.  How?
                raise ValueError("This shouldn't happen.")


def _get_last_email_list(email):
    """ Let's find the last email sent by this email.

    :arg email, the email address to search on the mailing lists.
    """
    print()
    print('Last emails on Fedora mailing lists:')
    log.debug(f'Searching activity for {email} on the Fedora mailing lists')
    url = ("https://lists.fedoraproject.org/archives/api/sender/"
           f"{quote(email, safe='@')}/emails/")

    data = fetch_json(url)

    if not data:
        print("   Error querying Fedora mailing lists")
        return False

    if not data["count"]:
        print("   No activity found on Fedora mailing lists")
        return

    for entry in data["results"]:
        ml = entry["mailinglist"].replace(
                'https://lists.fedoraproject.org/archives/api/list/',
                '')
        print_info_with_time(f"{email} as {entry["sender_name"]} mailed "
                             f"{ml[:-1]}",
                             datetime.fromisoformat(
                                 entry["date"]).timestamp())


def _get_bugzilla_history(email, fas_info, all_comments=False):
    """ Query the bugzilla for all bugs to which the provided email
    is either assigned or cc'ed. Then for each bug found, print the
    latest comment from this user (if any).

    :arg email, the email address used in the bugzilla and for which we
    are searching for activities.
    :arg all_comments, boolean to display all the comments made by this
    person on the bugzilla.
    """
    bzclient = Bugzilla(url='https://bugzilla.redhat.com/xmlrpc.cgi')

    print()
    print("Bugzilla activity (may not be the latest):")
    log.debug(f'Querying Bugzilla for email: {email}')

    try:
        bugs = bzclient.query({
            'bug_status': ['ASSIGNED', 'NEW', 'NEEDINFO', 'ON_DEV', 'POST',
                           'RELEASE_PENDING'],
            'email1': email,
            'emailassigned_to1': True,
            'emailcc1': True,
            'emailreporter1': True,
            'emailtype1': 'substring',
            'order': 'last_change_time DESC',
            'query_format': 'advanced',
        })

        if not bugs:
            print("   No activity found on Bugzilla")
            return

        # Retrieve the information about this user
        user = bzclient.getuser(email)

        for bug in bzclient.getbugs([bug.id for bug in bugs]):
            log.debug(f"Checking bug #{bug.id}")

            # Collect comments by this user
            user_coms = [com for com in bug.longdescs
                         if com['creator_id'] == user.userid]

            if user_coms:
                for comment in user_coms:
                    comment_time = parse_timestamp(comment['time'].value)
                    print_info_with_time(f"#{bug.id} "
                                         f"({bug.product}/{bug.component}) "
                                         f"{bug.summary}",
                                         comment_time)
                    if not all_comments:
                        break
            else:
                create_time = parse_timestamp(bug.creation_time.value)
                print_info_with_time(f"#{bug.id} "
                                     f"({bug.product}/{bug.component}) "
                                     f"{bug.summary}",
                                     create_time)

            # Try to check is bug assigned to this user
            # email check requires Bugzilla API key
            if bug.assigned_to in [email, fas_info.get('human_name', ''),
                                   fas_info.get('username', '')]:
                create_time = parse_timestamp(bug.creation_time.value)
                print_info_with_time(f"#{bug.id} got assigned to {email}",
                                     create_time)

    except xmlrpc.client.Fault as e:
        print(f"There was an error querying for '{email}':")
        print(e)
        return False


def _run_activity_check(label, check, *values, group_mode):
    if not group_mode:
        check(*values)
        return True

    # An error in a legacy activity check must not abort the rest of the group.
    try:
        return check(*values) is not False
    except Exception as exc:
        log.debug("Activity check failed", exc_info=True)
        print(f"   Error querying {label}: {exc}")
        return False


def _report_activity(args, username=None, fas_info=None):
    checks = []
    if username:
        if not args.nokoji:
            checks.append(("Koji", _get_koji_history, (username,)))
        if not args.nobodhi:
            checks.append(("Bodhi", _get_bodhi_history, (username,)))
        if not args.nofedmsg:
            checks.append(("Fedmsg", _get_fedmsg_history, (username,)))

    fas_info = fas_info or {}
    emails = fas_info.get("emails") or []
    email = args.email or (emails[0] if emails else None)
    bugemail = fas_info.get("rhbzemail") or email

    if not args.nolists:
        if email:
            checks.append(("mailing lists", _get_last_email_list, (email,)))
        elif args.group:
            print("   Mailing list check skipped (no email available).")
    if not args.nobz:
        if bugemail:
            checks.append(("Bugzilla", _get_bugzilla_history,
                           (bugemail, fas_info, args.all_comments)))
        elif args.group:
            print("   Bugzilla check skipped (no email available).")

    success = True
    for label, check, values in checks:
        if not _run_activity_check(label, check, *values,
                                   group_mode=bool(args.group)):
            success = False
    return success


def _print_group_profile(profile):
    for field, label in GROUP_PROFILE_FIELDS:
        value = profile.get(field)
        if field == "creation" and value:
            value = value.replace("T", " ", 1)
        elif isinstance(value, list):
            value = ", ".join(value)
        # Keep account-supplied text on one line and strip terminal controls.
        value = "".join(char if char.isprintable() else " "
                        for char in (value or "")).strip()
        print(f"  {label + ':':<16} {value or '—'}")


def _report_group(session, args):
    members = _get_group_members(session, args.group)
    try:
        sponsors = _get_group_sponsors(session, args.group)
    except FasError as exc:
        print(f"Error querying FASJSON sponsors: {exc}", file=sys.stderr)
        sponsors = None

    sponsor_count = "unknown" if sponsors is None else str(len(sponsors))
    print(f"FAS group {args.group}: {len(members)} member(s), "
          f"{sponsor_count} sponsor(s)")
    users = sorted(members | (sponsors or set()))
    fields = ("username", *(field for field, _ in GROUP_PROFILE_FIELDS))
    if args.activity:
        fields += ("rhbzemail",)

    success = sponsors is not None
    for username in users:
        if sponsors is None:
            role = "Member (sponsor status unknown)"
        elif username not in sponsors:
            role = "Member"
        elif username in members:
            role = "Member and sponsor"
        else:
            role = "Sponsor only"
        print(f"\nUsername: {username}")
        print(f"  Group role:      {role}")
        profile = {}
        try:
            profile = _get_fas_info(session, username, fields=fields)
        except FasError as exc:
            print(f"   Error querying FASJSON profile: {exc}")
            success = False
        else:
            _print_group_profile(profile)

        if args.activity and not _report_activity(args, username, profile):
            success = False

    return 0 if success else 1


def main():
    parser = setup_parser()
    args = parser.parse_args()

    if args.group == "":
        parser.error("--group requires a nonempty group name")
    if args.group and (args.email is not None or args.nofas):
        parser.error("--group cannot be used with --email or --nofas")
    if args.activity and not args.group:
        parser.error("--activity requires --group")

    if args.debug:
        log.setLevel(logging.DEBUG)
    elif args.verbose:
        log.setLevel(logging.INFO)

    if args.username and args.email:
        print("NOTE: username is enough — e-mail address(es) will be "
              "fetched from the FAS.")

    profile = {}
    if args.group or (args.username and not args.nofas):
        if not has_valid_kerberos_ticket():
            return 1
        try:
            with requests.Session() as session:
                session.auth = HTTPKerberosAuth()
                if args.group:
                    return _report_group(session, args)
                profile = _get_fas_info(session, args.username)
        except FasError as exc:
            print(f"Error querying FASJSON: {exc}", file=sys.stderr)
            return 1

    _report_activity(args, args.username, profile)
    return 0


def setup_parser():
    """
    Set the command line arguments.
    """

    parser = argparse.ArgumentParser(
        prog="fedora-active-user")
    # General connection options
    target = parser.add_mutually_exclusive_group()
    target.add_argument('-u', '--user', dest="username", help="FAS username")
    target.add_argument('-g', '--group', metavar="GROUP",
                        help="Show profiles and roles for group members and sponsors")
    parser.add_argument('--activity', action='store_true',
                        help="Include activity checks in a group report")
    parser.add_argument('--email', dest="email",
                        help="Bugzilla email looked for")
    parser.add_argument('--nofas', action='store_true',
                        help="Do not check FAS")
    parser.add_argument('--nokoji', action='store_true',
                        help="Do not check Koji")
    parser.add_argument('--nolists', action='store_true',
                        help="Do not check mailing lists")
    parser.add_argument('--nobodhi', action='store_true',
                        help="Do not check Bodhi")
    parser.add_argument('--nobz', action='store_true',
                        help="Do not check bugzilla")
    parser.add_argument('--nofedmsg', action='store_true',
                        help="Do not check Fedmsg")
    parser.add_argument('--all-comments', action='store_true',
                        help="Prints the date of all the comments made by this"
                             " person on Bugzilla")
    parser.add_argument('-v', '--verbose', action='store_true',
                        help="Gives more info about what's going on")
    parser.add_argument('-d', '--debug', action='store_true',
                        help="Outputs bunches of debugging info")
    return parser


if __name__ == '__main__':
    sys.exit(main())
