#!/usr/bin/env python3
#
# Downloads the SQLite database from https://github.com/CYB3RMX/MalwareHashDB/
# and dumps the content (MD5 hash values of malware and their descriptions)
# to a GNU/Linux compatible text hash file which has the following format:
#
# Values are separated by two blanks, first value contains the hash value,
# encoded in hex, lowercase; the second value contains a description,
# description may contain spaces. Example:
#
# f4c3fa43b5bdfaa0205990d25ce51c5a  Trojan.Win32.Emotet.471040.A
#
# You could use Jacksum to find malware on your disk(s):
#
# > jacksum -a md5 --wanted-list MalwareHashDB.dump.md5 --style linux .
#
# Progress and statistics go to standard output, warnings and infos go to
# standard error, so that both can be separated by redirection.
#
# see also: <https://jacksum.net>
# author: Johann N. Löfflmann <https://johann.loefflmann.net>
#


import argparse
import hashlib
import os
import pathlib
import re
import sqlite3
import sys
import tempfile

import requests


# init constants
DATABASE_REMOTE = 'https://github.com/CYB3RMX/MalwareHashDB/raw/main/HashDB'
DATABASE_LOCAL = "./HashDB"
MALWARE_HASHES_FILENAME = "MalwareHashDB.dump.md5"
NO_DESCRIPTION = "<malware, but no description>"
DESCRIPTION_SEPARATOR = " | "
SQLITE_MAGIC = b"SQLite format 3\x00"
MD5_PATTERN = re.compile(r'[0-9a-fA-F]{32}')
CONTROL_CHARACTERS_PATTERN = re.compile(r'[\x00-\x1f\x7f-\x9f\u2028\u2029]+')
CHUNK_SIZE = 1024 * 1024
DOWNLOAD_TIMEOUT = 60

HELP_DESCRIPTION = """\
Dump Malware Hash DataBase. Downloads the SQLite database from the
MalwareHashDB project and dumps the MD5 hash values of malware and their
descriptions to a GNU/Linux compatible text hash file, ready to be further
processed by tools such as Jacksum (https://jacksum.net).\
"""

HELP_EPILOG = """\
Copyright (C) 2023-2026 Johann N. Löfflmann <https://johann.loefflmann.net>
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.\
"""


class DumpError(Exception):
    """an expected failure, its text is meant to be read by the user"""


# functions
def message(text):
    """prints a warning, an info, or an error to standard error"""
    print(text, file=sys.stderr)


def parse_args():
    """parses the command line"""
    parser = argparse.ArgumentParser(
        description=HELP_DESCRIPTION,
        epilog=HELP_EPILOG,
        formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument(
        "-d", "--database", metavar="PATH", default=DATABASE_LOCAL,
        help=f"path of the local SQLite database\n(default: {DATABASE_LOCAL})")
    parser.add_argument(
        "-o", "--output", metavar="PATH", default=MALWARE_HASHES_FILENAME,
        help=f"path of the generated hash file\n(default: {MALWARE_HASHES_FILENAME})")
    parser.add_argument(
        "-u", "--url", metavar="URL", default=DATABASE_REMOTE,
        help=f"URL to download the database from\n(default: {DATABASE_REMOTE})")
    return parser.parse_args()


def yesno(prompt):
    """asks until the answer is y or n, an empty answer means yes"""
    while True:
        answer = input(prompt).strip().lower()
        if answer in ("", "y"):
            return True
        if answer == "n":
            return False
        print("Please enter y or n.")


def hashfile(filename):
    """returns the SHA-256 hash value of a file"""
    digest = hashlib.sha256()
    with open(filename, "rb") as f:
        while chunk := f.read(CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest()


def singular_or_plural(number):
    """returns a singular or plural text fragment, depending on the number"""
    return " has" if number == 1 else "s have"


def is_same_file(filename1, filename2):
    """tells whether two paths lead to the same file, which may not exist yet"""
    if os.path.exists(filename1) and os.path.exists(filename2):
        return os.path.samefile(filename1, filename2)
    return os.path.realpath(filename1) == os.path.realpath(filename2)


def decode_text(data):
    """decodes UTF-8 bytes, malformed input is replaced rather than rejected"""
    return data.decode("utf-8", errors="replace")


def clean_text(value):
    """returns a column value as a single line of text

    SQLite does not enforce column types, so the value can be of any type. The
    database is foreign data, so control characters (line breaks, tabs, but
    also terminal escape sequences) must reach neither the hash file nor the
    terminal.
    """
    if value is None:
        return ""
    text = decode_text(value) if isinstance(value, bytes) else str(value)
    return CONTROL_CHARACTERS_PATTERN.sub(" ", text).strip()


def connect_read_only(filename):
    """opens a database, raises sqlite3.Error if that is not possible

    Read-only means that a missing database is never created on the fly and
    that an existing one is never modified.
    """
    uri = pathlib.Path(filename).resolve().as_uri() + "?mode=ro"
    connection = sqlite3.connect(uri, uri=True)
    connection.text_factory = decode_text
    return connection


def check_database(filename):
    """raises ValueError if the file is not a readable MalwareHashDB database"""
    with open(filename, "rb") as f:
        if f.read(len(SQLITE_MAGIC)) != SQLITE_MAGIC:
            raise ValueError("the downloaded file is not a SQLite database "
                             "(the server may have returned an error page)")
    try:
        connection = connect_read_only(filename)
        try:
            # reads the entire table and requires the columns that we dump
            connection.execute("SELECT count(hash), count(name) FROM HashDB").fetchone()
        finally:
            connection.close()
    except sqlite3.Error as error:
        raise ValueError(f"the downloaded database is not readable: {error}") from error


def download_database(url, destination):
    """downloads the database and replaces the destination with it

    The download goes to a temporary file that is verified first, so that a
    failed download cannot destroy a database that is already there. If the
    destination is a symbolic link, the file it points to is replaced.
    """
    destination = os.path.realpath(destination)
    descriptor, temp_filename = tempfile.mkstemp(
        prefix=os.path.basename(destination) + ".", suffix=".part",
        dir=os.path.dirname(destination))
    try:
        with os.fdopen(descriptor, "wb") as temp_file:
            with requests.get(url, allow_redirects=True, stream=True,
                              timeout=DOWNLOAD_TIMEOUT) as response:
                response.raise_for_status()
                for chunk in response.iter_content(chunk_size=CHUNK_SIZE):
                    temp_file.write(chunk)
        check_database(temp_filename)
        if os.path.exists(destination):
            os.chmod(temp_filename, os.stat(destination).st_mode & 0o7777)
        else:
            os.chmod(temp_filename, 0o644)
        os.replace(temp_filename, destination)
    except BaseException:
        try:
            os.remove(temp_filename)
        except OSError:
            pass
        raise


def read_database(filename):
    """reads the entire database

    Returns the descriptions per hash value, how often each duplicate hash
    value occurs, the number of rows that have been ignored, and the number of
    rows that have been merged into an entry that was already there.
    """
    descriptions = {}
    duplicates = {}
    invalid_records = 0
    merged_records = 0

    connection = connect_read_only(filename)
    try:
        for record in connection.execute("SELECT hash, name FROM HashDB"):
            # hash value related
            hash_value = clean_text(record[0])
            if hash_value == "hash":  # it is the header of the table
                continue
            if hash_value == "":  # there is no hash value
                message("Warning: The hash value string is empty.")
                invalid_records += 1
                continue
            if not MD5_PATTERN.fullmatch(hash_value):  # not a MD5 hash value
                message(f"Warning: The string {hash_value} does not represent a valid hex encoded MD5 hash value.")
                invalid_records += 1
                continue
            hash_value = hash_value.lower()

            # add or update record
            if hash_value in descriptions:
                merged_records += 1
                duplicates[hash_value] = duplicates.get(hash_value, 1) + 1
            else:
                descriptions[hash_value] = set()
            description = clean_text(record[1])
            if description != "":
                descriptions[hash_value].add(description)
    finally:
        connection.close()

    return descriptions, duplicates, invalid_records, merged_records


def write_hash_file(filename, descriptions, duplicates):
    """writes the hash values and their descriptions to the hash file

    Returns the number of written records and the number of fixed records.
    """
    fixed_records = 0

    with open(filename, "w", newline='\n', encoding='utf-8') as malware_hashes:
        for hash_value, values in descriptions.items():
            if not values:  # there is no description
                description = NO_DESCRIPTION
                fixed_records += 1
                message(f"Warning: There is no description for hash value {hash_value}, I set the value to \"{NO_DESCRIPTION}\".")
            else:
                description = DESCRIPTION_SEPARATOR.join(sorted(values))
            if hash_value in duplicates:
                occurrences = duplicates[hash_value]
                if len(values) > 1:
                    message(f"Info: The hash value {hash_value} occurs {occurrences} times, merging descriptions: {description}")
                else:
                    message(f"Info: The hash value {hash_value} occurs {occurrences} times with the same description, keeping one record.")
            print(f"{hash_value}  {description}", file=malware_hashes)

    return len(descriptions), fixed_records


def update_database(database, url):
    """downloads the latest database if the user wants to"""
    database_exists = os.path.exists(database)
    state = "already there" if database_exists else "not there"
    if not yesno(f"The file called {database} is {state}, do you want to download the latest version from {url}? [y]: "):
        print("Ok.")
        return

    previous_hash = None
    if database_exists:
        print(f"Calculating hash of {database} ...")
        previous_hash = hashfile(database)

    print(f"Downloading the latest database from {url} and saving it to {database} ...")
    try:
        download_database(url, database)
    except (requests.RequestException, ValueError, OSError) as error:
        text = f"The download has failed: {error}"
        if database_exists:
            text += f"\nError: The file called {database} has been left untouched."
        raise DumpError(text) from error

    # give the user a hint whether it is required to generate the hash file
    if database_exists:
        print(f"Calculating hash of {database} ...")
        if hashfile(database) == previous_hash:
            print("This is the same database that we have had previously.")
        else:
            print("This is a new version of the database!")


def generate_hash_file(database, output):
    """dumps the database to the hash file if the user wants to"""
    if os.path.exists(output):
        print(f"The {output} is already there.")
        if not yesno("Do you want to regenerate the hash file? [y]: "):
            print("Ok.")
            return
    else:
        print(f"The {output} is not there.")

    print(f"Generating the hash file {output}, please wait ...")
    try:
        descriptions, duplicates, invalid_records, merged_records = read_database(database)
    except sqlite3.Error as error:
        raise DumpError(f"The file called {database} cannot be read as a MalwareHashDB database: {error}") from error

    try:
        successful_records, fixed_records = write_hash_file(output, descriptions, duplicates)
    except (OSError, KeyboardInterrupt):
        message(f"Error: The hash file {output} has not been written completely.")
        raise

    # print some statistics
    print()
    print(f"{invalid_records} invalid record{singular_or_plural(invalid_records)} been ignored.")
    print(f"{fixed_records} record{singular_or_plural(fixed_records)} been fixed.")
    print(f"{merged_records} record{singular_or_plural(merged_records)} been merged because of duplicate hash values.")
    print(f"{successful_records} valid MD5 record{singular_or_plural(successful_records)} been written to {output}.")


def main():
    """runs the script and returns its exit status"""
    args = parse_args()
    try:
        if is_same_file(args.database, args.output):
            raise DumpError(f"The database and the hash file must not be the same file: {args.output}")
        update_database(args.database, args.url)
        if not os.path.exists(args.database):
            raise DumpError(f"The file called {args.database} is not there, there is nothing to dump.")
        generate_hash_file(args.database, args.output)
    except (DumpError, OSError) as error:
        message(f"Error: {error}")
        return 1
    except EOFError:
        message("\nError: There is no input to read an answer from.")
        return 1
    except KeyboardInterrupt:
        message("\nInterrupted.")
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
