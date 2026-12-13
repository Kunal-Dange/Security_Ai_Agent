"""Draft an update to the CIS control catalog with Claude and web search.

Claude researches the current CIS AWS Foundations Benchmark and AWS's Security Hub
mapping, compares them with app/cis/catalog.py, and writes a review draft to
data/cis_catalog_review.md. Nothing is changed automatically: a person reviews the
draft and edits app/cis/catalog.py by hand.

Run from the project root:
    python -m scripts.refresh_cis_catalog
Needs ANTHROPIC_API_KEY (or `ant auth login`).
"""
import json
from pathlib import Path

import anthropic

from app import config
from app.cis.catalog import BENCHMARK_VERSION, CIS_CONTROLS

PROMPT = f"""Our tool keeps a catalog of CIS AWS Foundations Benchmark recommendations (currently v{BENCHMARK_VERSION}).
Research, using web search, (1) the latest CIS AWS Foundations Benchmark version and (2) AWS's documentation that maps
CIS AWS Foundations recommendations to Security Hub controls.

Then compare with our catalog below and produce a review in Markdown with these sections:
1. Latest version found, with source links.
2. Recommendations missing from our catalog (number, short paraphrased title, what evidence would prove it, Security Hub control if any).
3. Entries whose number, mapping or check looks wrong or outdated, with the correction.
4. Anything you could not confirm.
Paraphrase titles; do not copy CIS text. Cite a source URL for every claim.

Our catalog:
{json.dumps(CIS_CONTROLS, indent=1)}
"""


def main():
    client = anthropic.Anthropic()
    messages = [{"role": "user", "content": PROMPT}]
    tools = [
        {"type": "web_search_20260318", "name": "web_search", "max_uses": 12},
        {"type": "web_fetch_20260318", "name": "web_fetch", "max_uses": 8,
         "allowed_domains": ["docs.aws.amazon.com", "aws.amazon.com", "cisecurity.org", "www.cisecurity.org"]},
    ]
    for _ in range(6):  # resume server-tool turns that pause
        with client.messages.stream(model=config.CLAUDE_MODEL, max_tokens=32000, messages=messages,
                                    tools=tools, output_config={"effort": "high"}) as stream:
            response = stream.get_final_message()
        if response.stop_reason != "pause_turn":
            break
        messages = messages + [{"role": "assistant", "content": response.content}]
    if response.stop_reason == "refusal":
        raise SystemExit("Claude declined the request.")
    text = "\n".join(block.text for block in response.content if block.type == "text")
    out = Path("data/cis_catalog_review.md")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")
    print(f"Review draft written to {out}. Review it, then edit app/cis/catalog.py by hand.")


if __name__ == "__main__":
    main()
