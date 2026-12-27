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

You can use the text-based database dump to find malware on your devices with tools such as [Jacksum](https://github.com/jonelo/Jacksum), which can identify files by lists of hash values. This command searches the current directory and its subdirectories:

```
$ jacksum -a md5 --wanted-list MalwareHashDB.dump.md5 --style linux .
```

### Try it with the EICAR test file

You do not need real malware to see a match. The [EICAR test file](https://www.eicar.org/download-anti-malware-testfile/) was made for testing antivirus software: it is a harmless 68-byte text file (and at the same time a tiny DOS program that just prints a message), and antivirus products have agreed to report it as if it were malware.

> **Your antivirus software is supposed to interfere here.** If it is active, it will most likely block the download, or delete the file or move it to quarantine as soon as it is written. Jacksum then cannot find or read the file, and the test below does not work. That is neither an error of Jacksum nor of the dump, it only shows that your antivirus software is doing its job. Do not switch it off for this test, use the [variant without a file](#without-a-file) instead. On a device that is managed by your company, the test file can also raise an alert at your IT department.

The database does not contain the original file, but it does contain the variant that ends with a Windows line break (CRLF), which is 70 bytes long:

```
$ grep e7e5fa40569514ec442bbdf755d89c2f MalwareHashDB.dump.md5
e7e5fa40569514ec442bbdf755d89c2f  Marker.Dos.EICAR-Test-File.dyb
```

Download the original file, and create a copy that has the CRLF appended (Linux, macOS, or a Unix-like shell on Windows):

```
$ mkdir eicar
$ curl -o eicar/eicar.com.txt https://secure.eicar.org/eicar.com.txt
$ (cat eicar/eicar.com.txt; printf '\r\n') > eicar/eicar-crlf.com.txt
```

Jacksum recognizes the copy and prints the description from the dump in brackets. By default, it lists matching files only; with `--wanted-list-filter all` it also lists the files that do not match, followed by their hash value (output of Jacksum 4.0.2):

```
$ jacksum -a md5 --wanted-list MalwareHashDB.dump.md5 --wanted-list-filter all --style linux eicar
Jacksum: Info: Option --compat/--style has been set, setting implicitly -a md5 -E hex -F "#ESCAPETAG#CHECKSUM{hex} *#FILENAME", stdin-name=-
    MATCH  eicar/eicar-crlf.com.txt (Marker.Dos.EICAR-Test-File.dyb)
 NO MATCH  eicar/eicar.com.txt (44d88612fea8a8f36de82e1278abb02f)

Jacksum: total lines in wanted list: 368761
Jacksum: improperly formatted lines in wanted list: 0
Jacksum: properly formatted lines in wanted list: 368761
Jacksum: ignored lines (empty lines and comments): 0
Jacksum: correctness of wanted list: 100.00 %

Jacksum: total number of wanted hashes: 368761
Jacksum: files matching wanted hashes (MATCH): 1
Jacksum: files not matching wanted hashes (NO MATCH): 1

Jacksum: total files read successfully: 2
Jacksum: total bytes read: 138
Jacksum: total bytes read (human readable): 138 bytes
Jacksum: total file read errors: 0

Jacksum: elapsed time: 424 ms
```

The original file does not match, because its hash value is not in the database. Two additional bytes are enough to get a completely different hash value, so a list of hash values only finds exact copies of known files. It does not replace antivirus software, which also examines the content of files.

Delete the test files afterwards with `rm -r eicar`.

#### Without a file

If your antivirus software removes the test file, pass the data to Jacksum by standard input, so that it is never written to the disk:

```
$ (curl -s https://secure.eicar.org/eicar.com.txt; printf '\r\n') | jacksum -a md5 --wanted-list MalwareHashDB.dump.md5 --style linux -
[...]
    MATCH  <stdin> (Marker.Dos.EICAR-Test-File.dyb)
[...]
```

This does not help if the download itself is blocked, for example by a web filter.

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
