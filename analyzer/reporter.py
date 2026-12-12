"""
Write the alert files and the security report.

Outputs: alerts.csv, alerts.json, report.txt and report.html. The text and
HTML reports share the same numbers, so they always tell the same story.
"""

import collections
import csv
import html
import json
from datetime import datetime
from pathlib import Path

from .recommendations import PRIORITIES, get_actions
from .severity import explain_severity, rank

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low"]
TIME_FORMAT = "%Y-%m-%d %H:%M:%S"
CSV_COLUMNS = ["alert_id", "timestamp", "source_ip", "user", "event_type", "severity",
               "rule_name", "event_count", "first_seen", "last_seen", "description",
               "recommended_action"]


# ----------------------------------------------------------------- data helpers


def severity_counts(alerts):
    """Count the alerts per severity level."""
    counts = {level: 0 for level in SEVERITY_ORDER}
    for alert in alerts:
        counts[alert.severity] = counts.get(alert.severity, 0) + 1
    return counts


def events_by_source(stats):
    """Total events per log source."""
    totals = {}
    for item in stats:
        totals[item["source"]] = totals.get(item["source"], 0) + item["events"]
    return totals


def total_events(stats):
    return sum(item["events"] for item in stats)


def total_unparsed(stats):
    return sum(item["unparsed"] for item in stats)


def period_text(options):
    """The period in one line, for example 2026-12-05 to 2026-12-11."""
    start = str(options["start"])
    end = str(options["end"])
    if start == end:
        return start
    return "%s to %s" % (start, end)


def top_ips(alerts, events, limit):
    """The busiest suspicious IPs, with their alert and event counts."""
    alert_counts = collections.Counter(a.source_ip for a in alerts if a.source_ip)
    event_counts = collections.Counter(e.source_ip for e in events if e.source_ip)
    types = collections.defaultdict(set)
    for alert in alerts:
        if alert.source_ip:
            types[alert.source_ip].add(alert.event_type)

    rows = []
    for ip, count in alert_counts.most_common(limit):
        rows.append({"ip": ip, "alerts": count, "events": event_counts.get(ip, 0),
                     "types": sorted(types[ip])})
    return rows


def activity_by_day(events):
    """Events per calendar day, in date order."""
    counts = collections.Counter(event.timestamp.date() for event in events)
    return sorted(counts.items())


def activity_by_hour(events, day):
    """Events per hour of one day, always 24 rows."""
    counts = collections.Counter(event.timestamp.hour for event in events
                                 if event.timestamp.date() == day)
    return [(hour, counts.get(hour, 0)) for hour in range(24)]


def alerts_near_day(alerts, day):
    """Alerts whose first event falls on this day."""
    return [alert for alert in alerts if alert.first_seen.date() == day]


def serious_alerts(alerts):
    """Critical and High alerts, oldest first, for the timeline section."""
    serious = [alert for alert in alerts if alert.severity in ("Critical", "High")]
    serious.sort(key=lambda item: item.first_seen)
    return serious


def short_time(alert):
    """The time range of one alert, for example 14:02-14:06."""
    start = alert.first_seen.strftime("%H:%M")
    end = alert.last_seen.strftime("%H:%M")
    return start if start == end else start + "-" + end


def executive_summary(alerts, events, stats, options):
    """Three to five plain sentences for a manager."""
    counts = severity_counts(alerts)
    sentences = [
        "In this %s period, %s security events were analyzed." % (
            options["mode"], "{:,}".format(total_events(stats))),
        "%d alerts were raised, including %d Critical and %d High." % (
            len(alerts), counts["Critical"], counts["High"]),
    ]
    busiest = top_ips(alerts, events, 1)
    if busiest:
        sentences.append("The most active suspicious source was %s with %d alerts." % (
            busiest[0]["ip"], busiest[0]["alerts"]))
    if not alerts:
        sentences.append("No rule found suspicious activity in this period.")
    sentences.append("All detections are rule based, so an analyst must check each alert.")
    return " ".join(sentences)


def action_groups(alerts):
    """All recommended actions, grouped by urgency and ordered by severity.

    The alerts are walked from the most serious one down, so the actions that
    answer a Critical alert come before the actions for a Medium or Low one.
    Within one alert the order stays as written in recommendations.py.
    """
    grouped = {name: [] for name in PRIORITIES}
    ordered = sorted(alerts, key=lambda item: (-rank(item.severity), item.first_seen))
    for alert in ordered:
        for priority, action in get_actions(alert.event_type):
            if action not in grouped[priority]:
                grouped[priority].append(action)
    return grouped


# ----------------------------------------------------------------- alert files


def write_alerts_csv(alerts, path):
    """One row per alert, saved so Excel opens it cleanly."""
    with open(path, "w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(CSV_COLUMNS)
        for alert in alerts:
            writer.writerow([
                alert.alert_id,
                alert.first_seen.strftime(TIME_FORMAT),
                alert.source_ip,
                alert.user,
                alert.event_type,
                alert.severity,
                alert.rule_name,
                alert.event_count,
                alert.first_seen.strftime(TIME_FORMAT),
                alert.last_seen.strftime(TIME_FORMAT),
                alert.description,
                " | ".join(action for _, action in get_actions(alert.event_type)),
            ])
    return path


def write_alerts_json(alerts, stats, options, path):
    """The same data as JSON, with the evidence lines and pretty indentation."""
    document = {
        "generated": datetime.now().strftime(TIME_FORMAT),
        "mode": options["mode"],
        "period": {"start": str(options["start"]), "end": str(options["end"])},
        "files": stats,
        "summary": {
            "events": total_events(stats),
            "unparsed_lines": total_unparsed(stats),
            "alerts": len(alerts),
            "by_severity": severity_counts(alerts),
        },
        "alerts": [alert.as_dict() for alert in alerts],
    }
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(document, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    return path


# ----------------------------------------------------------------- text report


def text_title(options, stats):
    """Section 1: title, period, and the files that were read."""
    lines = [
        "=" * 72,
        "SECURITY REPORT - %s" % options["mode"].upper(),
        "=" * 72,
        "Period    : %s" % period_text(options),
        "Generated : %s" % datetime.now().strftime(TIME_FORMAT),
        "Log files :",
    ]
    for item in stats:
        lines.append("  %-8s %s" % (item["source"], item["path"]))
    lines.append("")
    return lines


def text_key_numbers(alerts, events, stats, options):
    """Section 3: event counts, unparsed lines, alert counts and the period table."""
    counts = severity_counts(alerts)
    lines = ["3. KEY NUMBERS", "-" * 72]
    lines.append("  %-24s %6d events" % ("Total events", total_events(stats)))
    for source, count in sorted(events_by_source(stats).items()):
        lines.append("  %-24s %6d events" % ("  from " + source, count))
    lines.append("  %-24s %6d lines" % ("Unparsed lines", total_unparsed(stats)))
    lines.append("  %-24s %6d" % ("Total alerts", len(alerts)))
    for level in SEVERITY_ORDER:
        lines.append("  %-24s %6d" % ("  " + level, counts[level]))
    lines.append("")

    if options["mode"] == "daily":
        lines.append("   Hourly activity on %s" % period_text(options))
        lines.append("   %-8s %8s %8s" % ("Hour", "Events", "Alerts"))
        for hour, count in activity_by_hour(events, options["start"]):
            alert_count = len([alert for alert in alerts
                               if alert.first_seen.hour == hour])
            lines.append("   %02d:00    %8d %8d" % (hour, count, alert_count))
    else:
        lines.append("   Activity per day")
        lines.append("   %-12s %8s %8s" % ("Date", "Events", "Alerts"))
        days = activity_by_day(events)
        for day, count in days:
            lines.append("   %-12s %8d %8d" % (day, count, len(alerts_near_day(alerts, day))))
        if days:
            busiest = max(days, key=lambda item: item[1])
            lines.append("")
            lines.append("   Busiest day: %s with %d events." % (busiest[0], busiest[1]))
    lines.append("")
    return lines


def text_alert_table(alerts):
    """Section 4: one line per alert."""
    lines = ["4. ALERTS BY SEVERITY", "-" * 72]
    lines.append("  %-18s %-16s %-15s %-26s %-9s" % ("ID", "Time", "Source IP", "Type", "Severity"))
    for alert in alerts:
        lines.append("  %-18s %-16s %-15s %-26s %-9s" % (
            alert.alert_id, alert.first_seen.strftime("%Y-%m-%d %H:%M"),
            alert.source_ip or "-", alert.event_type, alert.severity))
    if not alerts:
        lines.append("  No alerts in this period.")
    lines.append("")
    return lines


def text_top_ips(alerts, events, options):
    """Section 5: the busiest suspicious sources."""
    lines = ["5. TOP OFFENDING IPs", "-" * 72]
    limit = options.get("top_n_ips", 10)
    rows = top_ips(alerts, events, limit)
    if not rows:
        lines.append("  No suspicious source IPs in this period.")
    for row in rows:
        lines.append("  %-15s %3d alerts  %6d events  %s" % (
            row["ip"], row["alerts"], row["events"], ", ".join(row["types"])))
    lines.append("")
    return lines


def text_timeline(alerts):
    """Section 6: step by step order for Critical and High alerts."""
    lines = ["6. TIMELINE OF THE MOST SERIOUS INCIDENTS", "-" * 72]
    serious = serious_alerts(alerts)
    if not serious:
        lines.append("  No Critical or High alerts in this period.")
    for alert in serious:
        lines.append("  %s %-8s %-26s %-15s %s" % (
            short_time(alert), alert.severity, alert.event_type, alert.source_ip or "-",
            alert.description[:70]))
    lines.append("")
    return lines


def text_details(alerts):
    """Section 7: the full picture of every Critical and High alert."""
    lines = ["7. DETAILED ALERTS (CRITICAL AND HIGH)", "-" * 72]
    serious = serious_alerts(alerts)
    if not serious:
        lines.append("  Nothing to show.")
    for alert in serious:
        lines.append("  %s  %s  %s" % (alert.alert_id, alert.severity, alert.event_type))
        lines.append("  Time        : %s to %s" % (
            alert.first_seen.strftime(TIME_FORMAT), alert.last_seen.strftime(TIME_FORMAT)))
        lines.append("  Source IP   : %s" % (alert.source_ip or "-"))
        lines.append("  User        : %s" % (alert.user or "-"))
        lines.append("  Description : %s" % alert.description)
        lines.append("  Severity    : %s" % explain_severity(alert))
        lines.append("  Evidence    (%d events in total, first lines shown):" % alert.event_count)
        for line in alert.evidence:
            lines.append("    | %s" % line[:160])
        lines.append("  Recommended actions:")
        for priority, action in get_actions(alert.event_type):
            lines.append("    [%s] %s" % (priority, action))
        lines.append("")
    return lines


def text_actions(alerts):
    """Section 8: one prioritised checklist for all alerts together."""
    lines = ["8. RECOMMENDED DEFENSIVE ACTIONS", "-" * 72]
    grouped = action_groups(alerts)
    for priority in PRIORITIES:
        lines.append("  %s" % priority)
        if not grouped[priority]:
            lines.append("    (nothing in this group)")
        for action in grouped[priority]:
            lines.append("    [ ] %s" % action)
        lines.append("")
    return lines


def text_notes(alerts, stats, options):
    """Section 9: what the tool could not do, and honest warnings."""
    lines = ["9. LIMITATIONS AND NOTES", "-" * 72]
    lines.append("  Unparsed lines                 : %d" % total_unparsed(stats))
    lines.append("  Duplicate alerts merged        : %d" % options.get("merged_count", 0))
    trusted = options.get("trusted_ips", [])
    lines.append("  Trusted IPs ignored            : %s" % (", ".join(trusted) if trusted else "none"))
    lines.append("  Unreadable files               : %s" % (", ".join(options.get("errors", [])) or "none"))
    lines.append("  This tool reads files only. It never connects to the network and never blocks anything.")
    lines.append("  Detections are rule based, so an alert can be a false positive.")
    lines.append("  Check the evidence lines before you act on an alert.")
    lines.append("")
    return lines


def write_text_report(alerts, events, stats, options, path):
    """Build the plain text report and save it."""
    lines = []
    lines += text_title(options, stats)
    lines.append("1. REPORT PERIOD AND FILES")
    lines.append("-" * 72)
    lines.append("  %s report for %s." % (options["mode"].capitalize(), period_text(options)))
    lines.append("")
    lines.append("2. EXECUTIVE SUMMARY")
    lines.append("-" * 72)
    lines.append("  " + executive_summary(alerts, events, stats, options))
    lines.append("")
    lines += text_key_numbers(alerts, events, stats, options)
    lines += text_alert_table(alerts)
    lines += text_top_ips(alerts, events, options)
    lines += text_timeline(alerts)
    lines += text_details(alerts)
    lines += text_actions(alerts)
    lines += text_notes(alerts, stats, options)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


# ----------------------------------------------------------------- html report


def esc(text):
    """Escape text before it goes into HTML.

    Log lines are written by attackers and by strange software, so they may
    contain < or " characters. Escaping them means a malicious log line cannot
    break the report page or add a script to it.
    """
    return html.escape(str(text), quote=True)


def html_style():
    """The small inline stylesheet. No external fonts, scripts or images."""
    return """<style>
body { font-family: Arial, Helvetica, sans-serif; margin: 24px; color: #222; }
h1 { font-size: 22px; margin-bottom: 4px; }
h2 { font-size: 17px; margin-top: 26px; border-bottom: 1px solid #ccc; padding-bottom: 4px; }
table { border-collapse: collapse; width: 100%; margin-top: 8px; font-size: 13px; }
th, td { border: 1px solid #ccc; padding: 5px 7px; text-align: left; vertical-align: top; }
th { background: #f0f0f0; }
.summary { background: #f7f9fb; border: 1px solid #ccd6e0; padding: 12px 16px; margin: 16px 0; }
.sev { font-weight: bold; }
.critical { color: #a0001c; }
.high { color: #b4460a; }
.medium { color: #7a6100; }
.low { color: #1f6b2b; }
code { background: #f4f4f4; padding: 1px 3px; }
.small { color: #555; font-size: 12px; }
</style>"""


def html_severity(level):
    """A coloured severity label that still reads well in black and white."""
    return '<span class="sev %s">%s</span>' % (esc(level).lower(), esc(level))


def html_summary(alerts, events, stats, options):
    """The title, the period line and the summary box."""
    counts = severity_counts(alerts)
    return [
        "<h1>Security Log Analyzer &amp; Suspicious Activity Detector</h1>",
        '<p class="small">%s report for %s. Generated %s.</p>' % (
            esc(options["mode"].capitalize()), esc(period_text(options)),
            esc(datetime.now().strftime(TIME_FORMAT))),
        '<div class="summary"><strong>Summary</strong><p>%s</p><p>%s</p></div>' % (
            esc(executive_summary(alerts, events, stats, options)),
            esc("%d events, %d alerts: %d Critical, %d High, %d Medium, %d Low." % (
                total_events(stats), len(alerts), counts["Critical"], counts["High"],
                counts["Medium"], counts["Low"]))),
    ]


def html_tables(alerts, events, stats, options):
    """The file table, the activity table and the alert table."""
    parts = []
    parts.append("<h2>Files analyzed</h2><table><tr><th>Source</th><th>File</th>"
                 "<th>Events</th><th>Unparsed lines</th></tr>")
    for item in stats:
        parts.append("<tr><td>%s</td><td>%s</td><td>%d</td><td>%d</td></tr>" % (
            esc(item["source"]), esc(item["path"]), item["events"], item["unparsed"]))
    parts.append("</table>")

    parts.append("<h2>Activity</h2><table><tr><th>%s</th><th>Events</th><th>Alerts</th></tr>" % (
        "Hour" if options["mode"] == "daily" else "Date"))
    if options["mode"] == "daily":
        for hour, count in activity_by_hour(events, options["start"]):
            alert_count = len([a for a in alerts if a.first_seen.hour == hour])
            parts.append("<tr><td>%02d:00</td><td>%d</td><td>%d</td></tr>" % (hour, count, alert_count))
    else:
        for day, count in activity_by_day(events):
            parts.append("<tr><td>%s</td><td>%d</td><td>%d</td></tr>" % (
                esc(day), count, len(alerts_near_day(alerts, day))))
    parts.append("</table>")

    parts.append("<h2>Alerts</h2><table><tr><th>ID</th><th>Time</th><th>Source IP</th>"
                 "<th>User</th><th>Type</th><th>Severity</th></tr>")
    for alert in alerts:
        parts.append("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
            esc(alert.alert_id), esc(alert.first_seen.strftime("%Y-%m-%d %H:%M")),
            esc(alert.source_ip or "-"), esc(alert.user or "-"),
            esc(alert.event_type), html_severity(alert.severity)))
    parts.append("</table>")
    return parts


def html_incidents(alerts, stats, options):
    """The serious incidents, the combined actions and the notes."""
    parts = ["<h2>Most serious incidents</h2>"]
    for alert in serious_alerts(alerts):
        parts.append("<h3>%s - %s - %s (%s)</h3>" % (
            esc(alert.alert_id), esc(alert.event_type), esc(alert.source_ip or "-"),
            html_severity(alert.severity)))
        parts.append("<p>%s</p>" % esc(alert.description))
        parts.append('<p class="small">Severity: %s</p>' % esc(explain_severity(alert)))
        parts.append("<p><strong>Evidence</strong></p><pre>%s</pre>" % esc(
            "\n".join(alert.evidence)))
        parts.append("<ul>")
        for priority, action in get_actions(alert.event_type):
            parts.append("<li>[%s] %s</li>" % (esc(priority), esc(action)))
        parts.append("</ul>")

    parts.append("<h2>Recommended actions</h2>")
    grouped = action_groups(alerts)
    for priority in PRIORITIES:
        parts.append("<h3>%s</h3><ul>" % esc(priority))
        for action in grouped[priority]:
            parts.append("<li>%s</li>" % esc(action))
        parts.append("</ul>")

    parts.append("<h2>Limitations and notes</h2><ul>")
    parts.append("<li>Unparsed lines: %d</li>" % total_unparsed(stats))
    parts.append("<li>Duplicate alerts merged: %d</li>" % options.get("merged_count", 0))
    trusted = options.get("trusted_ips", [])
    parts.append("<li>Trusted IPs ignored: %s</li>" % esc(", ".join(trusted) if trusted else "none"))
    parts.append("<li>This tool reads files only. It never uses the network.</li>")
    parts.append("<li>Detections are rule based, so check each alert before you act.</li>")
    parts.append("</ul>")
    return parts


def html_report_body(alerts, events, stats, options):
    """Build the body of the HTML report, section by section."""
    parts = html_summary(alerts, events, stats, options)
    parts += html_tables(alerts, events, stats, options)
    parts += html_incidents(alerts, stats, options)
    return "\n".join(parts)


def write_html_report(alerts, events, stats, options, path):
    """Build one self-contained HTML file."""
    page = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        "<title>Security report %s</title>" % esc(period_text(options)),
        html_style(),
        "</head>",
        "<body>",
        html_report_body(alerts, events, stats, options),
        "</body>",
        "</html>",
    ]
    path.write_text("\n".join(page) + "\n", encoding="utf-8")
    return path


# ----------------------------------------------------------------- entry point


def write_reports(alerts, events, stats, options):
    """Write every output file and return the list of paths.

    options must hold: mode, start, end, out, write_html, merged_count,
    trusted_ips and top_n_ips.
    """
    for alert in alerts:
        alert.recommended_action = [action for _, action in get_actions(alert.event_type)]

    out = Path(options["out"])
    out.mkdir(parents=True, exist_ok=True)
    paths = [
        write_alerts_csv(alerts, out / "alerts.csv"),
        write_alerts_json(alerts, stats, options, out / "alerts.json"),
        write_text_report(alerts, events, stats, options, out / "report.txt"),
    ]
    if options.get("write_html", True):
        paths.append(write_html_report(alerts, events, stats, options,
                                       out / "report.html"))
    return paths
