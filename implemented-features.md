# Implemented features

## EXE pre-entry data listing

- The pre-entry byte listing recognizes likely Pascal short-string tables and renders them as
  comment-only `db` lines with a length byte and quoted ASCII spans. Apostrophes are escaped;
  extended codepage bytes and all uncertain/non-string bytes remain hexadecimal. This is a
  readability heuristic, not an assertion that every candidate is a string.

## EXE startup glue

- TP 7.0 startup matching handles the extended linked-unit startup sequence present in BOMBKI,
  in addition to the standard init, frame, and stack-check patterns.
