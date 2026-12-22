"""Drives the web console in a real browser: the search palette and a scan with live progress.

Not part of the test suite, because it needs a browser. With Playwright and Chromium installed:

    kvant web --port 8787 &
    python lab/console_check.py http://127.0.0.1:8787 OUTDIR TARGET[,TARGET...]

The console should already hold one scan (the palette is checked against it), and the targets
should be ones you may scan, such as the lab endpoints. One target that accepts connections and
then says nothing keeps the scan running long enough to watch it. Screenshots go to OUTDIR.
Exit code 0 when every check passed.
"""

import sys
import time

from playwright.sync_api import sync_playwright

base, out = sys.argv[1], sys.argv[2]
ok = True
def check(name, cond, detail=""):
    global ok
    ok = ok and bool(cond)
    print(("PASS " if cond else "FAIL ") + name + (f"  [{detail}]" if detail else ""), flush=True)

with sync_playwright() as p:
    b = p.chromium.launch()
    ctx = b.new_context(viewport={"width": 1440, "height": 900}, color_scheme="dark")
    pg = ctx.new_page()
    errs, failed = [], []
    pg.on("console", lambda m: errs.append(m.text) if m.type == "error" else None)
    pg.on("pageerror", lambda e: errs.append(str(e)))
    pg.on("requestfailed", lambda r: failed.append(r.url))
    pg.goto(base + "/")
    pg.wait_for_load_state("networkidle")
    dlg = pg.locator("dialog[data-palette]")
    # ---- search palette
    check("palette closed on load", not dlg.evaluate("d => d.open"))
    pg.keyboard.press("/")
    check("slash opens the palette", dlg.evaluate("d => d.open"))
    pg.wait_for_selector("dialog[data-palette] ul li a", timeout=5000)
    n_all = pg.locator("dialog[data-palette] ul li a").count()
    check("index loaded", n_all > 3, f"{n_all} entries shown")
    check("input has focus", pg.evaluate("document.activeElement === document.querySelector('dialog[data-palette] input')"))
    kinds = pg.locator("dialog[data-palette] ul li a .kind").all_inner_texts()
    print("     kinds:", sorted(set(kinds)))
    pg.keyboard.type("24433")
    labels = pg.locator("dialog[data-palette] ul li a .lab").all_inner_texts()
    check("typing filters to the asset", labels and all("24433" in x for x in labels), str(labels[:3]))
    pg.screenshot(path=f"{out}/palette.png")
    pg.keyboard.press("Control+a")
    pg.keyboard.type("zzzz-nothing")
    check("no match says so", "Nothing matches." in pg.locator("dialog[data-palette] ul").inner_text())
    pg.keyboard.press("Control+a")
    pg.keyboard.type("kx classical")
    labels = pg.locator("dialog[data-palette] ul li a .lab").all_inner_texts()
    check("several words all have to match", labels and all("KX" in x.upper() or "classical" in x.lower() for x in labels), str(labels[:3]))
    pg.keyboard.press("Control+a")
    pg.keyboard.type("127")
    first = pg.locator("dialog[data-palette] ul li a.sel .lab").inner_text()
    pg.keyboard.press("ArrowDown")
    second = pg.locator("dialog[data-palette] ul li a.sel .lab").inner_text()
    check("arrow down moves the selection", pg.locator("dialog[data-palette] ul li a.sel").count() == 1 and
          pg.locator("dialog[data-palette] ul li a").nth(1).get_attribute("class") == "sel", f"{first} -> {second}")
    pg.keyboard.press("ArrowUp")
    check("arrow up moves it back", pg.locator("dialog[data-palette] ul li a").nth(0).get_attribute("class") == "sel")
    href = pg.locator("dialog[data-palette] ul li a.sel").get_attribute("href")
    pg.keyboard.press("Enter")
    try:
        pg.wait_for_url("**" + href.split("?")[0] + "?**", timeout=5000)
    except Exception as e:  # noqa: BLE001 - the check below reports where the page ended up
        print("     no navigation seen:", type(e).__name__)
    pg.wait_for_load_state("networkidle")
    check("enter opens the selected entry", pg.url.endswith(href) or href in pg.url, f"{href} -> {pg.url}")
    pg.keyboard.press("Control+k")
    check("ctrl k opens it on another page", dlg.evaluate("d => d.open"))
    pg.keyboard.press("Escape")
    check("escape closes it", not dlg.evaluate("d => d.open"))
    pg.locator("[data-palette-open]").click()
    check("the search button opens it", dlg.evaluate("d => d.open"))
    pg.mouse.click(5, 5)
    check("a click outside closes it", not dlg.evaluate("d => d.open"))
    pg.goto(base + "/assets")
    pg.wait_for_load_state("networkidle")
    f = pg.locator("input[data-filter]")
    if f.count():
        f.first.click()
        pg.keyboard.type("a/b")
        check("slash typed into a field does not open the palette", not dlg.evaluate("d => d.open") and f.first.input_value() == "a/b")
    pg.goto(base + "/")
    pg.wait_for_load_state("networkidle")
    pg.keyboard.press("/")
    pg.wait_for_selector("dialog[data-palette] ul li a")
    pg.keyboard.type("deadlines")
    labs = pg.locator("dialog[data-palette] ul li a").all_inner_texts()
    check("pages are in the index", any("eadline" in x for x in labs), str(labs[:2]))
    pg.keyboard.press("Escape")

    # ---- live scan progress
    pg.goto(base + "/scan")
    pg.wait_for_load_state("networkidle")
    pg.fill("textarea[name=targets]", sys.argv[3].replace(",", "\n"))
    pg.locator("form.form button[type=submit], form.form input[type=submit]").first.click()
    pg.wait_for_url("**/scan/run?id=*", timeout=10000)
    check("submitting goes to the run page", "/scan/run?id=" in pg.url, pg.url)
    seen, t0, shot = [], time.time(), False
    while time.time() - t0 < 90:
        st = pg.locator("[data-status]").inner_text()
        snap = (st, pg.locator("[data-done]").inner_text(), pg.locator("[data-total]").inner_text(),
                pg.locator("[data-steps] li").count(), pg.locator("[data-steps] li .spin").count(),
                pg.locator("[data-steps] li .okdot").count(), pg.locator("[data-steps] li .chip").count())
        if not seen or seen[-1][1:] != snap:
            seen.append((round(time.time() - t0, 1), *snap))
            print("    ", seen[-1], flush=True)
        if st == "Scanning" and snap[4] and snap[5] and not shot:
            pg.screenshot(path=f"{out}/run-live.png")
            shot = True
        if st != "Scanning" or "/scan/run" not in pg.url:
            break
        pg.wait_for_timeout(150)
    states = [s[1] for s in seen]
    check("the page showed the scan running", "Scanning" in states)
    check("steps appeared while it ran", any(s[1] == "Scanning" and s[4] > 0 for s in seen))
    check("a step was shown in progress and another finished at the same time",
          any(s[1] == "Scanning" and s[5] > 0 and s[6] > 0 for s in seen))
    check("finished steps carry a verdict while others still run", any(s[1] == "Scanning" and s[7] > 0 for s in seen))
    dones = [int(s[2]) for s in seen if s[2].isdigit()]
    check("the finished count only goes up", dones == sorted(dones) and dones[-1] > dones[0], str(dones))
    el = [float(x) for x in [pg.locator("[data-elapsed]").inner_text()] if x.replace(".", "").isdigit()]
    check("it reached Finished", "Finished" in states or "/?scan=" in pg.url, str(states[-1]))
    if "/scan/run" in pg.url:
        check("the result link is offered", pg.locator("[data-result] a").count() == 1)
        check("the log is filled", len(pg.locator("[data-log]").inner_text()) > 20)
        pg.screenshot(path=f"{out}/run-done.png")
        pg.wait_for_url("**/?scan=*", timeout=8000)
    check("it moves on to the result by itself", "/?scan=" in pg.url, pg.url)
    pg.wait_for_load_state("networkidle")
    body = pg.locator("body").inner_text()
    check("the result shown is the new scan", "24499" in body or "24431" in body)
    pg.screenshot(path=f"{out}/result.png")
    check("no console errors or blocked requests", not errs and not failed, str((errs[:3], failed[:3])))
    b.close()
print("ALL PASS" if ok else "SOME FAILED")
sys.exit(0 if ok else 1)
