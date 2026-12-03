from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from egida.core.models import AuditReport


def write_html(report: AuditReport, destination: Path, template_dir: Path) -> None:
    env = Environment(loader=FileSystemLoader(template_dir), autoescape=select_autoescape(["html"]))
    rendered = env.get_template("report.html.j2").render(report=report)
    destination.write_text(rendered, encoding="utf-8")
