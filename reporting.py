"""История в SQLite и выгрузка отчёта в TXT, JSON и HTML."""

import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from tempfile import TemporaryDirectory

if __package__:
    from .criteria import DOMAIN_NAMES
else:
    from criteria import DOMAIN_NAMES


def json_text(value):
    return json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + "\n"


def record_assessment(db_path, result):
    scores = {
        "overall": result["overall_score"],
        **{domain: data["score"] for domain, data in result["components"].items()},
    }
    with closing(sqlite3.connect(db_path, timeout=15)) as db, db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS assessments (
                id INTEGER PRIMARY KEY,
                system_id TEXT NOT NULL,
                assessed_at TEXT NOT NULL,
                model_id TEXT NOT NULL,
                scores TEXT NOT NULL
            )
        """)
        db.execute("""
            CREATE INDEX IF NOT EXISTS assessments_system
            ON assessments(system_id, id)
        """)
        # Время и предыдущая запись определяются после получения блокировки записи.
        db.execute("BEGIN IMMEDIATE")
        assessed_at = datetime.now(timezone.utc).isoformat(timespec="microseconds")
        cursor = db.execute(
            "INSERT INTO assessments(system_id, assessed_at, model_id, scores) VALUES (?, ?, ?, ?)",
            (result["system_id"], assessed_at, result["model_id"], json_text(scores)),
        )
        rows = db.execute(
            "SELECT id, assessed_at, model_id, scores FROM assessments WHERE system_id = ? ORDER BY id",
            (result["system_id"],),
        )
        history = []
        previous = None
        for run_id, timestamp, model_id, scores_json in rows:
            comparable = model_id == result["model_id"]
            values = json.loads(scores_json)
            delta = None
            if comparable:
                # Пропускаем оценки по другим моделям, сохраняя их в общей истории.
                if previous is not None:
                    delta = {key: values[key] - previous[key] for key in values}
                previous = values
            history.append({
                "run_id": run_id, "assessed_at": timestamp, "model_id": model_id,
                "scores": values, "comparable": comparable, "delta": delta,
            })
        result.update(run_id=cursor.lastrowid, assessed_at=assessed_at, history=history)


def history_table(result):
    headers = ("Запуск", "Дата и время (UTC)", *DOMAIN_NAMES.values(), "Итог", "Δ итога, б.")
    rows = []
    for entry in result["history"]:
        values = entry["scores"]
        delta = entry["delta"]
        if not entry["comparable"]:
            change = "другая модель"
        elif delta is None:
            change = "—"
        else:
            change = f"{delta['overall']:+.2f}"
        rows.append((
            entry["run_id"], entry["assessed_at"],
            *(f"{values[key]:.2f}" for key in (*DOMAIN_NAMES, "overall")), change,
        ))
    return headers, rows


def text_report(result):
    lines = [
        "Демонстрационная оценка защищённости",
        f"Система {result['system_id']}",
        f"Дата и время (UTC) {result['assessed_at']}",
        f"Итог {result['overall_score']:.2f} из 100",
        "",
        "Согласованность матриц МАИ",
    ]
    for key, item in result["consistency"].items():
        name = DOMAIN_NAMES.get(key, "Матрица доменов")
        lines.append(f"{name} — CI {item['ci']:.4f}, CR {item['cr']:.4f}")
    lines.extend(result["warnings"])
    for data in result["components"].values():
        lines.extend(("", f"{data['title']} — {data['score']:.2f} из 100, вес {data['weight']:.2%}"))
        for check in data["criteria"].values():
            lines.append(f"  {check['title']} — {check['level']}/4. {check['level_description']}")

    lines.extend(("", "Рекомендации по убыванию упущенных баллов"))
    if not result["recommendations"]:
        lines.append("Все критерии достигли уровня 4.")
    for item in result["recommendations"]:
        lines.extend((
            f"  {DOMAIN_NAMES[item['domain']]} / {item['title']} — {item['lost_points']:.2f} б.",
            f"  {item['action']} Уровень {item['next_level']}. {item['next_level_description']}",
        ))
    headers, rows = history_table(result)
    lines.extend(("", "Динамика оценок", " | ".join(headers)))
    lines.extend(" | ".join(map(str, row)) for row in rows)
    return "\n".join(lines) + "\n"


def html_table(headers, rows):
    head = "".join(f'<th scope="col">{escape(title)}</th>' for title in headers)
    body = "".join(
        "<tr>" + "".join(f"<td>{escape(str(value))}</td>" for value in row) + "</tr>"
        for row in rows
    )
    return f"<div class='scroll'><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>"


def html_report(result):
    scores = [(data["title"], data["score"]) for data in result["components"].values()]
    scores.append(("Итог", result["overall_score"]))
    bars = "".join(
        f'<div class="bar"><span>{title}</span><meter min="0" max="100" value="{score:.6f}" '
        f'aria-label="{title}"></meter><b>{score:.2f}</b></div>'
        for title, score in scores
    )
    warnings = "".join(f"<li>{escape(message)}</li>" for message in result["warnings"])
    consistency_rows = [
        (DOMAIN_NAMES.get(key, "Матрица доменов"), f"{item['lambda_max']:.4f}",
         f"{item['ci']:.4f}", f"{item['cr']:.4f}", "Да" if item["consistent"] else "Нет")
        for key, item in result["consistency"].items()
    ]
    domain_rows = [
        (data["title"], f"{data['weight']:.2%}", f"{data['score']:.2f}", f"{data['contribution']:.2f}")
        for data in result["components"].values()
    ]
    criterion_rows = [
        (data["title"], item["title"], item["level"], item["level_description"],
         f"{item['global_weight']:.2%}", f"{item['lost_points']:.2f}")
        for data in result["components"].values() for item in data["criteria"].values()
    ]
    priority_rows = [
        (DOMAIN_NAMES[item["domain"]], item["title"], f"{item['lost_points']:.2f}", item["action"],
         f"{item['next_level']}. {item['next_level_description']}")
        for item in result["recommendations"]
    ]
    priorities = html_table(
        ("Домен", "Критерий", "Упущено, б.", "Действие", "Следующий уровень"), priority_rows
    ) if priority_rows else "<p>Все критерии достигли уровня 4.</p>"
    return f"""<!doctype html>
<html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Оценка защищённости</title>
<style>
body {{color:#172b3a;background:#f4f7f9;font:1rem/1.5 system-ui,sans-serif;margin:0}}
main {{max-width:70rem;margin:0 auto;padding:1.75rem clamp(1rem, 3vw, 2.5rem) 3rem}}
h1 {{line-height:1.15;margin-bottom:.5rem}}
h2 {{margin-top:2rem}}
.scroll {{overflow:auto;background:white;border:1px solid #d5dfe6;border-radius:.5rem}}
table {{width:100%;border-collapse:collapse;text-align:left}}
th,td {{padding:.6rem .8rem;border-bottom:1px solid #d5dfe6;vertical-align:top}}
th {{background:#e8eff4}}
tbody tr:last-child td {{border:0}}
.bars {{background:white;border:1px solid #d5dfe6;border-radius:.5rem;padding:1rem}}
.bar {{display:grid;grid-template-columns:4.5rem 1fr 4rem;gap:.6rem;align-items:center}}
meter {{width:100%;height:1.5rem}}
meter::-webkit-meter-optimum-value {{background:#166a79}}
meter::-moz-meter-bar {{background:#166a79}}
.warnings {{color:#862c1c}}
</style>
<main><h1>Демонстрационная оценка защищённости</h1>
<p>Система <strong>{escape(result["system_id"])}</strong><br>
<time>{escape(result["assessed_at"])}</time> (UTC)</p>
<h2>Баллы по доменам и итог</h2><div class="bars">{bars}</div>
{html_table(("Домен", "Вес", "Баллы из 100", "Вклад в итог, б."), domain_rows)}
<h2>Динамика оценок</h2>{html_table(*history_table(result))}
<p>Изменения рассчитаны относительно предыдущего запуска с той же моделью для этой системы.</p>
<h2>Рекомендации</h2>{priorities}
<h2>Зрелость по критериям</h2>
{html_table(("Домен", "Критерий", "Уровень (0–4)", "Описание", "Глобальный вес", "Упущено, б."), criterion_rows)}
<h2>Согласованность матриц МАИ</h2>
<ul class="warnings">{warnings}</ul>
{html_table(("Матрица", "λ max", "CI", "CR", "CR ≤ 0.10"), consistency_rows)}
</main></html>
"""


def export_reports(result, output_dir):
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    # Публикуем каталог одним переименованием, когда все три файла готовы.
    with TemporaryDirectory(dir=output_dir) as temporary:
        stage = Path(temporary)
        (stage / "report.txt").write_text(text_report(result), encoding="utf-8")
        (stage / "report.json").write_text(json_text(result), encoding="utf-8")
        (stage / "report.html").write_text(html_report(result), encoding="utf-8")
        timestamp = result["assessed_at"][:26].replace(":", "")
        target = output_dir / f"assessment-{timestamp}-{result['run_id']}"
        stage.rename(target)
    return target
