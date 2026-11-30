import sys
import re

STRINGS_FILE = "strings.txt"
STRINGS_MIN_LEN = 4

# Printable ASCII, as single bytes and as UTF-16LE code units
_ASCII_RE = re.compile(rb'[\x20-\x7e]{%d,}' % STRINGS_MIN_LEN)
_UTF16_RE = re.compile(rb'(?:[\x20-\x7e]\x00){%d,}' % STRINGS_MIN_LEN)


# Progress bar function
def printProgress(times, total, prefix='', suffix='', decimals=2, bar=100):
    filled = int(round(bar * times / float(total)))
    percents = round(100.00 * (times / float(total)), decimals)
    bar = '#' * filled + '-' * (bar - filled)
    sys.stdout.write('%s [%s] %s%s %s\r' %
                     (prefix, bar, percents, '%', suffix)),
    sys.stdout.flush()
    if times == total:
        print("\n")


# A very basic implementation of Strings.
# Writes one line per string to the open text file `out`:
#   <address in the target process> <A|U> <string>
# where A is an ASCII string and U a UTF-16LE one.
def strings(path, base, out):
    with open(path, 'rb') as infile:
        data = infile.read()
    found = [(m.start(), 'A', m.group().decode('ascii'))
             for m in _ASCII_RE.finditer(data)]
    found += [(m.start(), 'U', m.group().decode('utf-16-le'))
              for m in _UTF16_RE.finditer(data)]
    found.sort()
    for offset, kind, text in found:
        out.write('0x%016x %s %s\n' % (base + offset, kind, text))
    return len(found)


# Bytes as a single line of text, unprintable characters shown as dots
def printable(data, utf16=False):
    if utf16:
        text = data[:len(data) & ~1].decode('utf-16-le', errors='replace')
    else:
        text = data.decode('latin-1')
    return ''.join(c if ' ' <= c <= '~' else '.' for c in text)


# Normalize the name of application works better on frida
def normalize_app_name(appName=str):
    try:
        appName = int(appName)
    except ValueError:
        pass
    return appName
