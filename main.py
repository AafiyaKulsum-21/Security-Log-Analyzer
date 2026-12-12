"""
Command line entry point for the Security Log Analyzer.

It reads the log files you name, runs the detection rules, prints an alert
table, and writes the report files. The tool only reads from disk, so it is
safe to run anywhere.
"""

import argparse
import logging
import os
import sys
from datetime import datetime, timedelta
from pathlib import Path

import generate_logs
from analyzer.parsers import load_all
from analyzer.reporter import SEVERITY_ORDER, severity_counts, write_reports
from analyzer.rules import load_config, prepare_alerts, run_all_rules
from analyzer.severity import rank

TOOL_NAME = "Security Log Analyzer & Suspicious Activity Detector"
VERSION = "1.0"

SEVERITY_COLOURS = {
    "Critical": "\033[1;31m",   # bold red
    "High": "\033[33m",         # yellow
    "Medium": "\033[36m",       # cyan
    "Low": "\033[32m",          # green
}
RESET = "\033[0m"


def build_parser():
    """Create the command line parser with every option the tool uses."""
    parser = argparse.ArgumentParser(
        prog="main.py",
        description=TOOL_NAME + " - read security logs and report suspicious activity.",
    )
    parser.add_argument("--ssh", metavar="PATH", help="Linux SSH authentication log (auth.log).")
    parser.add_argument("--web", metavar="PATH", help="Web server access log (access.log).")
    parser.add_argument("--windows", metavar="PATH",
                        help="Windows security events exported as CSV.")
    parser.add_argument("--mode", choices=["daily", "weekly"], default="weekly",
                        help="Report period. Default: weekly.")
    parser.add_argument("--date", metavar="YYYY-MM-DD",
                        help="Day for daily mode, or last day for weekly mode. "
                             "Default: the newest date in the logs.")
    parser.add_argument("--config", metavar="PATH", default="config.json",
                        help="Config file. Default: config.json.")
    parser.add_argument("--out", metavar="PATH", default="output",
                        help="Output folder. Default: output.")
    parser.add_argument("--min-severity", choices=["low", "medium", "high", "critical"],
                        default="low",
                        help="Hide alerts below this level in the terminal table. "
                             "Default: low.")
    parser.add_argument("--demo", action="store_true",
                        help="Generate sample logs with seed 42 and analyze all three files.")
    parser.add_argument("--no-html", action="store_true", help="Do not write the HTML report.")
    parser.add_argument("--verbose", action="store_true", help="Print extra progress information.")
    return parser


def print_banner():
    """Print a short banner so the user knows the tool started."""
    print("=" * 78)
    print("%s  v%s" % (TOOL_NAME, VERSION))
    print("Defensive security. Reads log files only, never uses the network.")
    print("=" * 78)


def collect_paths(args):
    """Return the log paths as a dict, and fill them from the demo when asked."""
    if args.demo:
        print("\nDemo mode: writing the sample logs with seed 42 into sample_logs/...")
        generate_logs.generate(seed=42, days=7, out="sample_logs")
        folder = Path("sample_logs")
        return {"ssh": str(folder / "auth.log"), "web": str(folder / "access.log"),
                "windows": str(folder / "windows_security.csv")}
    return {"ssh": args.ssh, "web": args.web, "windows": args.windows}


def read_logs(paths, default_year):
    """Read each file and return (events, stats, errors).

    A missing file, a permission problem, or a bad file gives one friendly
    line and the run continues with the other files.
    """
    events = []
    stats = []
    errors = []
    for source, path in paths.items():
        if not path:
            continue
        try:
            file_events, file_stats = load_all({source: path}, default_year)
        except FileNotFoundError:
            print("  %-8s %s -> file not found. Check the path." % (source, path))
            errors.append(path)
            continue
        except PermissionError:
            print("  %-8s %s -> permission denied. Try a copy of the file." % (source, path))
            errors.append(path)
            continue
        except ValueError as error:
            print("  %-8s %s -> cannot read this file: %s" % (source, path, error))
            errors.append(path)
            continue
        except OSError as error:
            print("  %-8s %s -> could not be opened: %s" % (source, path, error))
            errors.append(path)
            continue

        events.extend(file_events)
        stats.extend(file_stats)
        item = file_stats[0]
        print("  %-8s %-42s %6d events, %d unparsed lines"
              % (item["source"], item["path"], item["events"], item["unparsed"]))
        if item["events"] == 0:
            print("           This file has no usable events. Is it empty or in another format?")

    events.sort(key=lambda event: event.timestamp)
    return events, stats, errors


def resolve_period(events, args):
    """Work out the first and last day of the report. Return (start, end) or (None, None)."""
    newest = max(event.timestamp for event in events).date()
    if args.date:
        try:
            chosen = datetime.strptime(args.date, "%Y-%m-%d").date()
        except ValueError:
            print("\nThe --date value must look like 2026-12-09 (year-month-day).")
            return None, None
    else:
        chosen = newest

    if args.mode == "daily":
        return chosen, chosen
    return chosen - timedelta(days=6), chosen


def filter_events(events, start, end):
    """Keep only the events inside the report period."""
    return [event for event in events if start <= event.timestamp.date() <= end]


def use_colour():
    """True only when the output goes to a real terminal, so files stay plain."""
    if os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty()


def print_alerts(alerts, min_severity):
    """Print the alert table, hiding levels below the chosen minimum."""
    limit = rank(min_severity.capitalize())
    shown = [alert for alert in alerts if rank(alert.severity) >= limit]
    colour = use_colour()

    print("\nAlerts (%d raised, %d shown)" % (len(alerts), len(shown)))
    print("-" * 78)
    if not shown:
        print("  Nothing at or above this level in the period.")
    print("  %-16s %-9s %-15s %-27s %s" % ("Time", "Severity", "Source IP", "Type", "Description"))
    for alert in shown:
        paint = SEVERITY_COLOURS.get(alert.severity, "") if colour else ""
        reset = RESET if paint else ""
        print("  %-16s %s%-9s%s %-15s %-27s %s" % (
            alert.first_seen.strftime("%Y-%m-%d %H:%M"),
            paint, alert.severity, reset,
            alert.source_ip or "-", alert.event_type, alert.description[:52]))
    print("-" * 78)


def print_counts(alerts):
    """Print a short count per severity."""
    counts = severity_counts(alerts)
    parts = ["%s %d" % (level, counts.get(level, 0)) for level in SEVERITY_ORDER]
    print("  " + "   ".join(parts))


def run(args):
    """Do the whole job and return the exit code."""
    print("\nLog files")
    print("-" * 78)
    paths = collect_paths(args)
    given_paths = [path for path in paths.values() if path]
    if not given_paths:
        print("\nNo log files given. Use --ssh, --web, --windows, or --demo.")
        print("Example: python main.py --demo")
        return 1

    config = load_config(args.config)
    events, stats, errors = read_logs(paths, datetime.now().year)
    if not events:
        if len(errors) == len(given_paths):
            print("\nNone of the log files could be read. Nothing to analyze.")
            return 2
        print("\nThe files opened, but no events were found in them.")
        return 1

    start, end = resolve_period(events, args)
    if start is None:
        return 1
    period_events = filter_events(events, start, end)
    print("\nPeriod: %s to %s (%s mode), %d events in the period"
          % (start, end, args.mode, len(period_events)))

    alerts, merged = prepare_alerts(run_all_rules(period_events, config), config)
    print_alerts(alerts, args.min_severity)
    print_counts(alerts)

    options = {
        "mode": args.mode, "start": start, "end": end, "out": args.out,
        "write_html": not args.no_html, "merged_count": merged,
        "trusted_ips": config.get("trusted_ips", {}).get("ips", []),
        "top_n_ips": config["report"]["top_n_ips"], "errors": errors,
    }
    try:
        files = write_reports(alerts, period_events, stats, options)
    except OSError as error:
        print("\nCould not write the reports: %s" % error)
        return 1

    print("\nOutput files")
    print("-" * 78)
    for path in files:
        print("  " + str(path))
    if args.verbose:
        print("\nVerbose: %d events read, %d in the period, %d alerts, %d merged."
              % (len(events), len(period_events), len(alerts), merged))
    return 0


def main(argv=None):
    """Parse the arguments, set up logging, and run."""
    parser = build_parser()
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING,
                        format="%(levelname)s: %(message)s")
    print_banner()
    return run(args)


if __name__ == "__main__":
    sys.exit(main())
