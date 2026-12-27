# dumahadaba

Dump Malware Hash DataBase. The script downloads the SQLite database from https://github.com/CYB3RMX/MalwareHashDB/ and dumps the content (MD5 hash values of malware and their descriptions)
to a GNU/Linux-compatible text hash file so that it can be further processed by tools that can handle plain-text lists of hash values. The script also detects records in HashDB that have a hash value but no description (those are fixed in the dump), records that do not represent valid MD5 hash values (those are ignored), and hash values that occur more than once (their descriptions are merged into a single record).

Progress and statistics are written to standard output, while warnings and infos are written to standard error, so that you can separate them by redirection.

## Dump the database

```
$ ./dumahadaba.py
The file called ./HashDB is already there, do you want to download the latest version from https://github.com/CYB3RMX/MalwareHashDB/raw/main/HashDB? [y]:
Calculating hash of ./HashDB ...
Downloading the latest database from https://github.com/CYB3RMX/MalwareHashDB/raw/main/HashDB and saving it to ./HashDB ...
Calculating hash of ./HashDB ...
This is the same database that we have had previously.
The MalwareHashDB.dump.md5 is already there.
Do you want to regenerate the hash file? [y]:
Generating the hash file MalwareHashDB.dump.md5, please wait ...
Info: The hash value 3f4a16b29f2f0532b7ce3e7656799125 occurs 2 times, merging descriptions: Trojan.GenericKD.39059716 | Trojan.Win32.Agent2.4!c
Info: The hash value d5d2c4ac6c724cd63b69ca054713e278 occurs 2 times, merging descriptions: Trojan.GenericKD.39061147 | win/malicious_confidence_100% (W)
[5 more info lines]

0 invalid records have been ignored.
0 records have been fixed.
7 records have been merged because of duplicate hash values.
368761 valid MD5 records have been written to MalwareHashDB.dump.md5.
```

The database is downloaded to a temporary file and is only put in place after it has been verified to be a readable MalwareHashDB database, so a failed download cannot destroy the copy that you already have.

## Options

```
$ ./dumahadaba.py --help
usage: dumahadaba.py [-h] [-d PATH] [-o PATH] [-u URL]

options:
  -h, --help           show this help message and exit
  -d, --database PATH  path of the local SQLite database
                       (default: ./HashDB)
  -o, --output PATH    path of the generated hash file
                       (default: MalwareHashDB.dump.md5)
  -u, --url URL        URL to download the database from
                       (default: https://github.com/CYB3RMX/MalwareHashDB/raw/main/HashDB)
```

## Use the dump

You can use the text-based database dump to find malware on your devices with tools such as [Jacksum](https://github.com/jonelo/Jacksum), which can identify files by lists of hash values.

```
$ jacksum -a md5 --wanted-list MalwareHashDB.dump.md5 --style linux .
Jacksum: Info: Option --compat/-style has been set, setting implicitly -a md5 -E hex -F "#ESCAPETAG#CHECKSUM{hex} *#FILENAME", stdin-name=-

Jacksum: total lines in check file: 336587
Jacksum: improperly formatted lines in check file: 0
Jacksum: properly formatted lines in check file: 336587
Jacksum: ignored lines (empty lines and comments): 0
Jacksum: correctness of check file: 100.00 %

Jacksum: total number of wanted hashes: 336587
Jacksum: files matching wanted hashes (MATCH): 0
Jacksum: files not matching wanted hashes (NO MATCH): 5

Jacksum: total files read successfully: 5
Jacksum: total bytes read: 60637434
Jacksum: total bytes read (human readable): 57 MiB, 848 KiB, 250 bytes
Jacksum: total file read errors: 0

Jacksum: elapsed time: 7 s, 153 ms
```

## Requirements

Python 3 and the [requests](https://pypi.org/project/requests/) package. Everything else comes from the standard library.

On systems where the Python installation is managed by a package manager
(Homebrew on macOS, or a Debian/Ubuntu system Python), `pip install requests`
refuses to write into it (`error: externally-managed-environment`). Use a
virtual environment in the directory of the script instead:

```
python3 -m venv .venv
.venv/bin/pip install requests
.venv/bin/python3 dumahadaba.py
```

## Tests

The unit tests do not access the network. Run them in the directory of the script, with the virtual environment if you use one:

```
.venv/bin/python3 -m unittest
```
