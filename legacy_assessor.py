import json
import os
from typing import Dict, List, Tuple

class SecurityComponent:
    def __init__(self, name: str, config: Dict):
        self.name = name
        self.config = config
        self.score = 0.0
        self.max_score = 0.0
        self.issues = []

    def evaluate(self) -> Tuple[float, float, List[str]]:
        self.score = 0.0
        self.max_score = 0.0
        self.issues = []
        self._evaluate_impl()
        return self.score, self.max_score, self.issues

    def _evaluate_impl(self):
        raise NotImplementedError

class IDSIPSComponent(SecurityComponent):
    def _evaluate_impl(self):
        checks = [
            ("multi_thread", 3, "Многопоточность включена"),
            ("rule_optimization", 2, "Оптимизация правил активна"),
            ("packet_buffer", 2, "Буферизация пакетов настроена"),
            ("resource_limits", 1, "Ограничения CPU/RAM заданы"),
            ("signature_updates", 2, "Автообновление сигнатур"),
        ]
        for key, weight, desc in checks:
            self.max_score += weight
            val = self.config.get(key, False)
            if val:
                self.score += weight
            else:
                self.issues.append(f"Отсутствует: {desc} (вес {weight})")
        product = self.config.get("product", "").lower()
        if product in ["suricata", "snort", "zeek"]:
            self.max_score += 1
            if product == "zeek" and self.config.get("zeek_cluster", False):
                self.score += 1
            elif product in ["suricata", "snort"] and self.config.get("inline_mode", False):
                self.score += 1
            else:
                self.issues.append(f"Для {product} не настроен рекомендуемый режим (кластер/inline).")
        else:
            self.issues.append("Продукт не указан или не распознан.")

class SIEMComponent(SecurityComponent):
    def _evaluate_impl(self):
        checks = [
            ("log_collection", 3, "Настроен сбор со всех источников"),
            ("normalization", 2, "Нормализация в общий формат (CEF/JSON/ECS)"),
            ("correlation_rules", 3, "Настроены правила корреляции"),
            ("alert_prioritization", 2, "Приоритизация алертов настроена"),
            ("log_retention", 1, "Установлен период хранения логов"),
        ]
        for key, weight, desc in checks:
            self.max_score += weight
            val = self.config.get(key, False)
            if val:
                self.score += weight
            else:
                self.issues.append(f"Отсутствует: {desc} (вес {weight})")

        sources = self.config.get("data_sources", [])
        required = ["firewall", "endpoint", "ids", "os"]
        missing = [s for s in required if s not in sources]
        if missing:
            self.issues.append(f"Не все источники данных подключены: {missing}")
            self.max_score += 2
        else:
            self.score += 2
            self.max_score += 2

class SOARComponent(SecurityComponent):
    def _evaluate_impl(self):
        checks = [
            ("playbooks_defined", 3, "Созданы плейбуки для типовых инцидентов"),
            ("connectors_active", 3, "Настроены коннекторы к внешним системам"),
            ("automation_enabled", 2, "Автоматическое реагирование включено"),
            ("ticketing", 2, "Интеграция с системой тикетов"),
            ("incident_closure", 1, "Процедура закрытия инцидентов"),
        ]
        for key, weight, desc in checks:
            self.max_score += weight
            val = self.config.get(key, False)
            if val:
                self.score += weight
            else:
                self.issues.append(f"Отсутствует: {desc} (вес {weight})")

        if self.config.get("feedback_to_ids", False):
            self.score += 1
        else:
            self.issues.append("Нет обратной связи с IDS/IPS (обновление правил)")
        self.max_score += 1

class SystemSecurityAssessor:
    def __init__(self, config: Dict):
        self.config = config
        self.ids = IDSIPSComponent("IDS/IPS", config.get("ids", {}))
        self.siem = SIEMComponent("SIEM", config.get("siem", {}))
        self.soar = SOARComponent("SOAR", config.get("soar", {}))

    def evaluate(self) -> Dict:
        result = {
            "components": {},
            "overall_score": 0.0,
            "overall_max": 0.0,
            "overall_percent": 0.0,
            "all_issues": [],
            "recommendations": []
        }

        for comp in [self.ids, self.siem, self.soar]:
            score, max_score, issues = comp.evaluate()
            percent = (score / max_score * 100) if max_score > 0 else 0
            result["components"][comp.name] = {
                "score": score,
                "max_score": max_score,
                "percent": round(percent, 2),
                "issues": issues
            }
            result["overall_score"] += score
            result["overall_max"] += max_score
            result["all_issues"].extend(issues)

        if result["overall_max"] > 0:
            result["overall_percent"] = round(
                result["overall_score"] / result["overall_max"] * 100, 2
            )
        else:
            result["overall_percent"] = 0.0

        critical = [i for i in result["all_issues"] if "вес" in i and int(i.split("вес")[-1].strip(")")) >= 3]
        if critical:
            result["recommendations"].append("🔴 Устраните критически важные недостатки (вес ≥ 3):")
            result["recommendations"].extend([f"  - {c}" for c in critical])
        if result["overall_percent"] < 70:
            result["recommendations"].append("⚠️ Общий уровень защищённости ниже 70% – требуется доработка.")
        else:
            if result["overall_percent"] < 85:
                result["recommendations"].append("✅ Уровень приемлемый, но есть резервы для улучшения.")
            else:
                result["recommendations"].append("🏆 Высокий уровень защищённости, рекомендовано поддерживать.")

        return result

def load_config_from_file(filepath: str) -> Dict:
    if not os.path.exists(filepath):
        print(f"Файл {filepath} не найден. Будет использован пример.")
        return get_example_config()
    with open(filepath, 'r', encoding='utf-8') as f:
        return json.load(f)

def get_example_config() -> Dict:
    return {
        "ids": {
            "product": "Suricata",
            "multi_thread": True,
            "rule_optimization": False,
            "packet_buffer": True,
            "resource_limits": True,
            "signature_updates": True,
            "inline_mode": True
        },
        "siem": {
            "log_collection": True,
            "normalization": True,
            "correlation_rules": False,
            "alert_prioritization": True,
            "log_retention": True,
            "data_sources": ["firewall", "endpoint", "ids"]
        },
        "soar": {
            "playbooks_defined": True,
            "connectors_active": True,
            "automation_enabled": False,
            "ticketing": True,
            "incident_closure": False,
            "feedback_to_ids": True
        }
    }

def interactive_config() -> Dict:
    config = {"ids": {}, "siem": {}, "soar": {}}
    print("\n=== Оценка защищённости системы ===\n")
    print("Введите параметры (y/n):")

    print("\n--- IDS/IPS ---")
    config["ids"]["product"] = input("Продукт (Suricata/Snort/Zeek): ").strip()
    config["ids"]["multi_thread"] = input("Многопоточность включена? (y/n): ").lower() == 'y'
    config["ids"]["rule_optimization"] = input("Оптимизация правил активна? (y/n): ").lower() == 'y'
    config["ids"]["packet_buffer"] = input("Буферизация пакетов настроена? (y/n): ").lower() == 'y'
    config["ids"]["resource_limits"] = input("Ограничения CPU/RAM заданы? (y/n): ").lower() == 'y'
    config["ids"]["signature_updates"] = input("Автообновление сигнатур? (y/n): ").lower() == 'y'
    config["ids"]["inline_mode"] = input("Режим inline (для Suricata/Snort) или кластер (для Zeek)? (y/n): ").lower() == 'y'

    print("\n--- SIEM ---")
    config["siem"]["log_collection"] = input("Сбор логов со всех источников настроен? (y/n): ").lower() == 'y'
    config["siem"]["normalization"] = input("Нормализация в общий формат выполняется? (y/n): ").lower() == 'y'
    config["siem"]["correlation_rules"] = input("Правила корреляции настроены? (y/n): ").lower() == 'y'
    config["siem"]["alert_prioritization"] = input("Приоритизация алертов настроена? (y/n): ").lower() == 'y'
    config["siem"]["log_retention"] = input("Период хранения логов задан? (y/n): ").lower() == 'y'
    sources = input("Источники данных (через запятую, например: firewall,endpoint,ids,os): ").strip()
    config["siem"]["data_sources"] = [s.strip() for s in sources.split(',') if s.strip()]

    print("\n--- SOAR ---")
    config["soar"]["playbooks_defined"] = input("Плейбуки для типовых инцидентов созданы? (y/n): ").lower() == 'y'
    config["soar"]["connectors_active"] = input("Коннекторы к внешним системам активны? (y/n): ").lower() == 'y'
    config["soar"]["automation_enabled"] = input("Автоматическое реагирование включено? (y/n): ").lower() == 'y'
    config["soar"]["ticketing"] = input("Интеграция с системой тикетов настроена? (y/n): ").lower() == 'y'
    config["soar"]["incident_closure"] = input("Процедура закрытия инцидентов определена? (y/n): ").lower() == 'y'
    config["soar"]["feedback_to_ids"] = input("Обратная связь с IDS/IPS (обновление правил) настроена? (y/n): ").lower() == 'y'

    return config

def print_report(result: Dict):
    print("\n" + "=" * 60)
    print("        ОТЧЁТ О ПРЕДВАРИТЕЛЬНОЙ ОЦЕНКЕ ЗАЩИЩЁННОСТИ")
    print("=" * 60)
    for comp, data in result["components"].items():
        print(f"\n► {comp}:")
        print(f" Баллы: {data['score']:.1f} / {data['max_score']:.1f}  ({data['percent']}%)")
        if data["issues"]:
            print("   ❗ Замечания:")
            for issue in data["issues"]:
                print(f"      - {issue}")
        else:
            print("   ✅ Замечаний нет.")

    print("\n" + "-" * 60)
    print(f"ИТОГОВАЯ ОЦЕНКА: {result['overall_score']:.1f} / {result['overall_max']:.1f}  ({result['overall_percent']}%)")
    print("\nРЕКОМЕНДАЦИИ:")
    for rec in result["recommendations"]:
        print(f"  {rec}")
    print("=" * 60 + "\n")

def save_report_to_file(result: Dict, filename: str = "security_report.txt"):
    with open(filename, 'w', encoding='utf-8') as f:
        f.write("ОТЧЁТ О ПРЕДВАРИТЕЛЬНОЙ ОЦЕНКЕ ЗАЩИЩЁННОСТИ\n")
        f.write("=" * 60 + "\n")
        for comp, data in result["components"].items():
            f.write(f"\n{comp}:\n")
            f.write(f"  Баллы: {data['score']:.1f} / {data['max_score']:.1f}  ({data['percent']}%)\n")
            if data["issues"]:
                f.write("  Замечания:\n")
                for issue in data["issues"]:
                    f.write(f"    - {issue}\n")
            else:
                f.write("  Замечаний нет.\n")
        f.write("\n" + "-" * 60 + "\n")
        f.write(f"ИТОГОВАЯ ОЦЕНКА: {result['overall_score']:.1f} / {result['overall_max']:.1f}  ({result['overall_percent']}%)\n")
        f.write("\nРЕКОМЕНДАЦИИ:\n")
        for rec in result["recommendations"]:
            f.write(f"  {rec}\n")
    print(f"Отчёт сохранён в {filename}")

def main():
    mode = input("Загрузить конфигурацию из файлы (f) или ввести вручную (i)? [f/i]: ").strip().lower()
    if mode == 'f':
        filepath = input("Введите путь к JSON-файлу: ").strip()
        config = load_config_from_file(filepath)
    else:
        config = interactive_config()

    assessor = SystemSecurityAssessor(config)
    result = assessor.evaluate()

    print_report(result)

    save = input("Сохранить отчет в файл? (y/n): ").strip().lower()
    if save == 'y':
        filename = input("Имя файла (по умолчанию security_report.txt): ").strip() or "ssecurity_report.txt"
        save_report_to_file(result, filename)

if __name__ == "__main__":
    main()