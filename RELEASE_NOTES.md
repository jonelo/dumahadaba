# Release Notes

## Dec 27, 2026, v1.0.1

### Fixed

- `--database` and `--output` can no longer lead to the same file. Previously the hash file was written over the database.
- A downloaded database is also checked for the columns `hash` and `name` before it replaces the local one. Previously a `HashDB` table with other columns passed the check, replaced the good database, and only then made the dump fail.
- If the local database is a symbolic link, a download updates the file it points to. Previously the link itself was replaced by a regular file.
- Control characters in the database, such as terminal escape sequences, vertical tabs, or Unicode line separators, are replaced by a space, so they reach neither the hash file nor the terminal. Previously only line breaks and tabs were replaced. A sequence of control characters, such as CR LF, now becomes one space instead of several.
- Values that are not text (SQLite does not enforce column types) and malformed UTF-8 no longer abort the dump.
- File errors, such as a directory given as a path, missing permissions, or a full disk, the end of the input, and Ctrl+C end the script with a message and a non-zero status instead of a traceback. If the hash file could not be written completely, the script says so.
- The prompts also accept `Y` and `N`, and ignore surrounding spaces.

### Added

- Unit tests in `test_dumahadaba.py`, which need neither the network nor additional packages.

### Effect on the generated hash file

None for the current database, the dump is identical to the one of v1.0.0.


## Sept 28, 2026, v1.0.0

### Fixed

- A failed download no longer destroys the database that is already there. The response status is now checked, the download goes to a temporary file, and that file replaces the local database only after it has been verified to start with the SQLite magic bytes and to contain a readable `HashDB` table. Previously an error page returned by the server was written straight over the local `HashDB`, which was then lost and made the next step fail with `file is not a database`.
- Declining the download when no database is there no longer ends in a traceback. Previously `sqlite3.connect()` created an empty `HashDB` file and the script died with `no such table: HashDB`. The script now reports the missing database and exits with a non-zero status, and it opens databases read-only so it can never create or modify one.
- The MD5 validation actually validates now. The former pattern `[a-z0-9]{32}` was unanchored and not restricted to hex digits, so it accepted a 40 character SHA-1 hash, a string such as `garbage_<md5>_garbage`, and 32 letters `z`, and each of those was written to the hash file as if it were an MD5 hash value. It also rejected valid uppercase MD5 hash values instead of accepting them. The check is now a full match against `[0-9a-fA-F]{32}`, and uppercase hash values are normalized to lowercase.
- Hash values that occur more than once no longer lose their descriptions. The descriptions of a duplicate hash value are merged into one record, separated by ` | ` and sorted, so the result does not depend on the row order of the database. Every duplicate is reported, and the number of merged records is part of the statistics. Previously the description read last silently overwrote the others.
- The hash file is written as UTF-8 instead of in the encoding of the current locale, so a description outside of ASCII can no longer abort the run with a `UnicodeEncodeError` after all the work has been done.
- `hashfile()` reads the file it is given instead of always reading the module constant, and it reads in chunks rather than loading the whole database into memory.
- A `NULL` hash value or description is treated like an empty one instead of raising an `AttributeError`, and the columns are selected by name (`SELECT hash, name`) instead of by position.
- Warnings and infos go to standard error, progress and statistics go to standard output, so both can be separated by redirection.
- `sys.exit()` is used instead of the `exit()` built-in from `site`, which is not available in every environment, the database connection is closed, the rows are iterated instead of being fetched all at once, and an embedded line break in a description becomes a space instead of gluing two words together.
- Typos in the output and in the comments: "lastest", "depentend".

### Added

- Command line options: `-d`/`--database` for the local database, `-o`/`--output` for the generated hash file, `-u`/`--url` for the download location, and `-h`/`--help` for a short help that also states the copyright and the license. The defaults are unchanged, so a call without arguments behaves as before.


### Effect on the generated hash file

Against the current database (368,768 rows), the dump still has 368,761 lines. Exactly seven of them change: the ones whose hash value occurs twice now carry both descriptions instead of only one. The remaining fixes do not change the output for this database, because all of its hash values are already lowercase MD5 and none of its descriptions is outside of ASCII.


## Commited, not released on Nov 7, 2023

first public code of the script

