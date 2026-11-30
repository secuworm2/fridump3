# fridump3
Fridump is an open source memory dumping tool, primarily aimed to penetration testers and developers. Fridump is using the Frida framework to dump accessible memory addresses from any platform supported. It can be used from a Windows, Linux or Mac OS X system to dump the memory of an iOS, Android or Windows application.

This project is based on the following project: [https://github.com/Nightbringer21/fridump](https://github.com/Nightbringer21/fridump) and the pending PR concerning the python3 support (especially from [georgepetz](https://github.com/georgepetz) . Additionally I added the network support in addition to the USB support.

FYI: I will destroy this repo is the Fridump author will integrate the pending PR concerning Python3 support.

Usage
---

```
usage: fridump [-h] [-o dir] [-u] [-H HOST] [-D ID] [-f] [--wait seconds] [-r] [--module name]
               [--addr-range START-END] [--skip-mapped] [-s] [--max-size bytes] [--scan text]
               [--scan-hex pattern] [-v]
               process

positional arguments:
  process               the process that you will be injecting to: name, PID or app identifier
                        (with -f: the program or app identifier to spawn)

options:
  -h, --help            show this help message and exit
  -o, --out dir         output directory, created if missing (def: 'dump/<process>_<timestamp>')
  -v, --verbose         verbose

target:
  -u, -U, --usb         device connected over usb
  -H, --host HOST       device connected over IP
  -D, --device ID       device with the given ID (see frida-ls-devices)
  -f, --spawn           spawn the process instead of attaching to a running one
  --wait seconds        with -f: time to let the process run before dumping (def: 5)

memory selection:
  -r, --read-only       dump read-only parts of memory. More data, more errors
  --module name         only memory that belongs to this module (repeatable)
  --addr-range START-END
                        only memory inside this address range (hex)
  --skip-mapped         skip memory that is backed by a file

dump:
  -s, --strings         run strings (ASCII and UTF-16) on the dump. Saved in output dir.
  --max-size bytes      maximum size of dump file in bytes (def: 20971520)

scan (search on the device instead of dumping):
  --scan text           search memory for this text, as UTF-8 and as UTF-16
  --scan-hex pattern    search memory for a Frida hex pattern, e.g. "de ad ?? ef"
```

Examples
---

```
python fridump3.py -U "My App"                      # attach by process name
python fridump3.py -U com.example.app -s            # attach by app identifier, extract strings
python fridump3.py -U -f com.example.app --wait 10  # spawn, let it run 10 seconds, then dump
python fridump3.py -U 1234 --scan "Bearer "         # search memory without dumping
python fridump3.py -U 1234 --module libnative.so    # only one module's memory
```

Output
---

Each run writes to its own directory, `dump/<process>_<timestamp>/` unless `-o` is given:

- `0x<address>_dump.data`: raw memory, named after the address it was read from. Regions larger than `--max-size` are split into several files. A region that cannot be read in one go is read page by page and only its readable parts are saved.
- `maps.json`: index of the dump. For every region: base, size, protection, module, backing file, the dump files that hold it and the number of bytes that could not be read. It is also written when a dump is aborted (`"complete": false`).
- `strings.txt` (with `-s`): one line per string, `<address> <A|U> <string>`, where `A` is an ASCII string and `U` a UTF-16LE one.

`--scan` and `--scan-hex` search on the device and print the matches; nothing is written to disk.
