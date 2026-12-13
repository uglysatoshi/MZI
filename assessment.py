"""Расчёт зрелости ИС и проверка конфигураций."""

import hashlib
import json
import math
from pathlib import Path

if __package__:
    from .criteria import CATALOG, DOMAIN_NAMES
else:
    from criteria import CATALOG, DOMAIN_NAMES


MODEL_PATH = Path(__file__).with_name("model.json")
MAX_LEVEL = 4
CONSISTENCY_LIMIT = 0.10
RANDOM_INDEX = {3: 0.58, 4: 0.90, 5: 1.12, 6: 1.24}


def unique_fields(pairs):
    """Выявить повторяющиеся ключи до преобразования JSON в словарь."""
    fields = {}
    for key, value in pairs:
        if key in fields:
            raise ValueError(f"Поле JSON повторяется: {key}")
        fields[key] = value
    return fields


def reject_constant(token):
    raise ValueError(f"Недопустимое значение JSON: {token}")


def read_json(path):
    try:
        return json.loads(
            Path(path).read_text(encoding="utf-8-sig"),
            object_pairs_hook=unique_fields,
            parse_constant=reject_constant,
        )
    except (OSError, ValueError, RecursionError) as error:
        raise ValueError(f"{path}: {error}") from error


def require_fields(value, expected, location):
    if not isinstance(value, dict):
        raise ValueError(f"{location}: ожидается объект JSON.")
    expected = set(expected)
    missing = sorted(expected - value.keys())
    extra = sorted(value.keys() - expected)
    if missing or extra:
        raise ValueError(f"{location}: отсутствуют {missing}, неизвестные поля {extra}.")


def read_profile(path):
    profile = read_json(path)
    require_fields(profile, ("system_id", "maturity"), str(path))
    system_id = profile["system_id"]
    if (not isinstance(system_id, str) or not 1 <= len(system_id) <= 100
            or system_id != system_id.strip() or not system_id.isprintable()):
        raise ValueError("system_id: укажите 1–100 печатных символов без пробелов по краям.")
    maturity = profile["maturity"]
    require_fields(maturity, CATALOG, "maturity")
    for domain, criteria in CATALOG.items():
        require_fields(maturity[domain], (criterion.key for criterion in criteria), f"maturity.{domain}")
        for key, level in maturity[domain].items():
            # bool наследуется от int, но true и false не являются уровнями зрелости.
            if type(level) is not int or not 0 <= level <= MAX_LEVEL:
                raise ValueError(f"maturity.{domain}.{key}: ожидается целое число от 0 до {MAX_LEVEL}.")
    return profile


def matrix_weights(judgment, keys, location):
    require_fields(judgment, ("order", "matrix"), location)
    if judgment["order"] != list(keys):
        raise ValueError(f"{location}.order: ожидается {list(keys)}.")
    matrix = judgment["matrix"]
    n = len(keys)
    if (not isinstance(matrix, list) or len(matrix) != n
            or any(not isinstance(row, list) or len(row) != n for row in matrix)):
        raise ValueError(f"{location}.matrix: ожидается матрица {n} × {n}.")
    for i, row in enumerate(matrix):
        for j, value in enumerate(row):
            if type(value) not in (int, float) or not 1 / 9 <= value <= 9:
                raise ValueError(f"{location}.matrix[{i}][{j}]: ожидается число от 1/9 до 9.")
            if i == j and value != 1:
                raise ValueError(f"{location}.matrix[{i}][{j}]: в диагонали должна быть единица.")
    for i, row in enumerate(matrix):
        for j in range(i + 1, n):
            if not math.isclose(row[j] * matrix[j][i], 1, rel_tol=1e-8):
                raise ValueError(f"{location}.matrix: элементы ({i}, {j}) и ({j}, {i}) должны быть обратными.")

    # Нормирование на каждом шаге удерживает сумму весов равной единице.
    # На собственном векторе сумма компонент A·w равна главному собственному числу.
    weights = [1 / n] * n
    for _ in range(1000):
        product = [math.fsum(a * w for a, w in zip(row, weights)) for row in matrix]
        eigenvalue = math.fsum(product)
        next_weights = [value / eigenvalue for value in product]
        difference = max(abs(a - b) for a, b in zip(weights, next_weights))
        weights = next_weights
        if difference < 1e-12:
            break
    else:
        raise ValueError(f"{location}: степенной метод не сошёлся.")

    ci = max(0.0, (eigenvalue - n) / (n - 1))
    cr = ci / RANDOM_INDEX[n]
    return {
        "weights": dict(zip(keys, weights)),
        "lambda_max": eigenvalue,
        "ci": ci,
        "cr": cr,
        "consistent": cr <= CONSISTENCY_LIMIT,
    }


def read_model(path=MODEL_PATH):
    model = read_json(path)
    require_fields(model, ("domains", "criteria"), str(path))
    require_fields(model["criteria"], CATALOG, "criteria")
    diagnostics = {"domains": matrix_weights(model["domains"], tuple(CATALOG), "domains")}
    for domain, criteria in CATALOG.items():
        keys = tuple(criterion.key for criterion in criteria)
        diagnostics[domain] = matrix_weights(model["criteria"][domain], keys, f"criteria.{domain}")
    # Версия формулы и описания уровней входят в идентификатор сравнимости.
    signature = {
        "formula": 1,
        "max_level": MAX_LEVEL,
        "model": model,
        "rubrics": {domain: {c.key: c.levels for c in items} for domain, items in CATALOG.items()},
    }
    fingerprint = hashlib.sha256(
        json.dumps(signature, sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    return diagnostics, fingerprint


def assess(profile, diagnostics, fingerprint):
    domain_weights = diagnostics["domains"]["weights"]
    components = {}
    recommendations = []
    for domain, criteria in CATALOG.items():
        domain_weight = domain_weights[domain]
        checks = {}
        for criterion in criteria:
            level = profile["maturity"][domain][criterion.key]
            weight = diagnostics[domain]["weights"][criterion.key]
            # Глобальный вес переводит дефицит критерия в баллы итоговой шкалы.
            global_weight = domain_weight * weight
            lost_points = 100 * global_weight * (MAX_LEVEL - level) / MAX_LEVEL
            checks[criterion.key] = {
                "title": criterion.title,
                "level": level,
                "level_description": criterion.levels[level],
                "weight": weight,
                "global_weight": global_weight,
                "lost_points": lost_points,
            }
            if lost_points > 0:
                recommendations.append({
                    "domain": domain,
                    "criterion": criterion.key,
                    "title": criterion.title,
                    "action": criterion.action,
                    "next_level": level + 1,
                    "next_level_description": criterion.levels[level + 1],
                    "lost_points": lost_points,
                })
        score = min(100, 100 * math.fsum(item["weight"] * item["level"] / MAX_LEVEL for item in checks.values()))
        components[domain] = {
            "title": DOMAIN_NAMES[domain],
            "score": score,
            "weight": domain_weight,
            "contribution": domain_weight * score,
            "criteria": checks,
        }

    recommendations.sort(key=lambda item: -item["lost_points"])
    warnings = []
    for key, diagnostic in diagnostics.items():
        if not diagnostic["consistent"]:
            name = DOMAIN_NAMES.get(key, "Матрица доменов")
            warnings.append(
                f"{name}: CR = {diagnostic['cr']:.4f} выше {CONSISTENCY_LIMIT:.2f}. "
                "Эксперту следует пересмотреть попарные суждения."
            )
    return {
        "schema_version": 1,
        "system_id": profile["system_id"],
        "model_id": fingerprint,
        "overall_score": min(100, math.fsum(item["contribution"] for item in components.values())),
        "max_score": 100,
        "components": components,
        "consistency_limit": CONSISTENCY_LIMIT,
        "consistency": diagnostics,
        "warnings": warnings,
        "recommendations": recommendations,
    }
