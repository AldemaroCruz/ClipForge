"""Known bilingual speech events for the protected INT translation rehearsal."""

import json


FILENAME = "translation.mp4"
DURATION = 54
SPAN = {"es": (4, 19), "en": (29, 44)}
TITLES = {"es": "Original de Lucía", "en": "Maya's original export"}
TEXT = {
    "es": ("Lucía no vendió el equipo Atlas.", "Pesaba 14 kilogramos.", "Entregó 3 cajas en Córdoba."),
    "en": ("Maya did not sell the Orion camera.", "It weighed 18 kilograms.", "She delivered 5 boxes to Boston."),
}
E02_REPLAY = {
    "run_id": "46177890510",
    "artifact_id": "15276704346",
    "report_sha256": "97810331979bb64eb8b9344b293b8bf34b56b57fbdf87c0d153604bf7277aa94",
    "source_commit": "1e5785ca8ed8601e1b487cfb1d5d2714dfd5440f",
    "video_sha256": "3ff333ffabc07faece8b212fd8463027919cbb8ef329c0418d23eaf51f249a8b",
    "provider_run_id": "14a90b7f593e49c69a310ba3fa1ced62",
}
E02_REPLAY_TEXT_SHA256 = "9d814f659ceae1f5f1d405acbf6e58c7f63a4d2b89fc44d05b28dc6b134d78db"


def cues(language):
    return [{"start": 5 * index, "end": 5 * (index + 1), "text": text}
            for index, text in enumerate(TEXT[language])]


def timeline():
    rows = []
    for language, (start, _) in SPAN.items():
        for cue in cues(language):
            row = {**cue, "start": start + cue["start"], "end": start + cue["end"]}
            words = []
            if language == "es":
                for index, word in enumerate(row["text"].split()):
                    offset = row["start"] + .2 + index * .76
                    words.append({"start": round(offset, 2), "end": round(offset + .7, 2), "text": word})
            rows.append({**row, "language": language, "words": words})
    return rows


def recipe():
    events = []
    for row in timeline():
        source = row["words"] or [{**row, "start": row["start"] + .2, "end": row["end"] - .1}]
        events.extend({"language": row["language"], "start": word["start"],
                       "duration": round(word["end"] - word["start"], 2), "text": word["text"]}
                      for word in source)
    return {"duration": DURATION, "speech": events}


if __name__ == "__main__":
    print(json.dumps(recipe(), ensure_ascii=False))
