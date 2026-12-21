from pathlib import Path

PAGE = (Path(__file__).with_name("page.html")).read_text(encoding="utf-8")
