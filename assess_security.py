"""Командный интерфейс демонстрационной оценки защищённости."""

import argparse
import sqlite3
import sys
from pathlib import Path

# Один интерфейс используется установленной командой и при запуске файла из проекта.
if __package__:
    from .assessment import MODEL_PATH, assess, read_model, read_profile
    from .criteria import CATALOG, DOMAIN_NAMES
    from .reporting import export_reports, record_assessment
else:
    from assessment import MODEL_PATH, assess, read_model, read_profile
    from criteria import CATALOG, DOMAIN_NAMES
    from reporting import export_reports, record_assessment


def main(argv=None):
    parser = argparse.ArgumentParser(description="Демонстрационная оценка защищённости ИС")
    parser.add_argument("config", type=Path, nargs="?", help="JSON-профиль зрелости")
    parser.add_argument("--model", type=Path, default=MODEL_PATH, help="JSON с матрицами МАИ")
    parser.add_argument("--history", type=Path, default=Path("history.sqlite3"), help="база истории SQLite")
    parser.add_argument("--output-dir", type=Path, default=Path("reports"), help="каталог отчётов")
    parser.add_argument("--catalog", action="store_true", help="показать уровни зрелости по всем критериям")
    args = parser.parse_args(argv)
    if args.catalog:
        if args.config is not None:
            parser.error("--catalog используется без файла конфигурации")
        for domain, criteria in CATALOG.items():
            print(f"\n{DOMAIN_NAMES[domain]}")
            for criterion in criteria:
                print(f"{criterion.title} ({criterion.key})")
                for level, description in enumerate(criterion.levels):
                    print(f"  {level}. {description}")
        return 0
    if args.config is None:
        parser.error("укажите JSON-профиль или --catalog")

    try:
        profile = read_profile(args.config)
        diagnostics, fingerprint = read_model(args.model)
        result = assess(profile, diagnostics, fingerprint)
        # История сохраняет завершённый расчёт независимо от доступности каталога отчётов.
        record_assessment(args.history, result)
    except (ValueError, sqlite3.Error, OSError) as error:
        print(f"Ошибка оценки: {error}", file=sys.stderr)
        return 2
    for warning in result["warnings"]:
        print(f"Предупреждение: {warning}", file=sys.stderr)
    print(f"{result['system_id']} — {result['overall_score']:.2f} из 100")
    latest = result["history"][-1]
    if latest["delta"] is None:
        print("Первая оценка этой системы по текущей модели.")
    else:
        changes = " / ".join(
            f"{title} {latest['delta'][key]:+.2f}" for key, title in DOMAIN_NAMES.items()
        )
        print(f"Изменение, б.: {changes} / итог {latest['delta']['overall']:+.2f}")
    try:
        report_dir = export_reports(result, args.output_dir)
    except OSError as error:
        print(f"Оценка сохранена в истории. Ошибка экспорта: {error}", file=sys.stderr)
        return 2
    print(f"Отчёты TXT, JSON и HTML: {report_dir.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
