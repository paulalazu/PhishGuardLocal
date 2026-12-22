"""Generate dashboard figures from measured numbers. Pure SVG. Run after the benchmark."""
import json
from html import escape
from pathlib import Path
from backend.server import calculate_roi

ROOT = Path(__file__).resolve().parents[1]
DEST = ROOT / "docs/figures"
BLUE, GREEN, GOLD, FG, DIM = "#75bcff", "#5ee6be", "#fdc45e", "#f0f6ff", "#afc2d9"


def text(x,y,s,size=17,fill=FG,weight=500,anchor="start"):
    return (f'<text x="{x}" y="{y}" font-size="{size}" font-weight="{weight}" fill="{fill}" '
            f'text-anchor="{anchor}">{escape(str(s))}</text>')


def rect(x,y,w,h,fill):
    return f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="4" fill="{fill}"/>'


def save(name, title, subtitle, body, height):
    svg = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 840 {height}" width="840" height="{height}">'
           '<g font-family="Arial, sans-serif">'+rect(0,0,840,height,"#0b1426")+
           text(28,40,title,25,FG,700)+text(28,70,subtitle,16,DIM)+body+'</g></svg>')
    (DEST/(name+".svg")).write_text(svg,encoding="utf-8")


def draw(summary):
    data = list(summary["models"].values())
    height = len(data)*48+142
    for filename,title,subtitle,cols in [
        ("language_breakdown","F1 by language","Same 24 source messages in each column. RO and RU are machine translations.",["EN","RO","RU"]),
        ("confusion_matrices","Classification counts","Columns separate detections from false alarms and misses.",["TP","FP","TN","FN"]),
        ("latency_comparison","Observed time per email","Milliseconds on a shared CPU. Combined arms add feature time to the model call.",["Mean (ms)","p95 (ms)"])]:
        body = ""
        for j,col in enumerate(cols):
            x = 290 + (j+.5)*515/len(cols)
            body += text(x,110,col,17,DIM,600,"middle")
            for i,m in enumerate(data):
                y = 147+i*48
                if j==0:
                    body += text(28,y,m["name"],19)
                if filename=="language_breakdown":
                    v = f'{m["paired"][col.lower()]["f1"]:.1%}'
                elif filename=="confusion_matrices":
                    v = m["overall"][col.lower()]
                else:
                    v = f'{m[("mean_ms","p95_ms")[j]]:,.3f}'
                body += rect(x-213/len(cols),y-24,426/len(cols),34,"#192b43")
                body += text(x,y,v,20,GOLD if col in ("FP","FN") else BLUE,600,"middle")
        save(filename,title,subtitle,body,height)
    body = ""
    for i,m in enumerate(data):
        y = 132+48*i
        l,h = m["f1_ci95"]
        f = m["overall"]["f1"]
        body += text(28,y,m["name"],19)+rect(268,y-14,442,11,"#1c3049")
        body += rect(268,y-14,442*f,11,GREEN)
        body += rect(268+442*l,y-11,442*(h-l),4,FG)
        body += f'<circle cx="{268+442*f}" cy="{y-9}" r="6" fill="{FG}"/>'
        body += text(803,y,f"{f:.1%}",19,FG,700,"end")
    save("benchmark_metrics","Phishing F1 on held-out messages","Bars start at zero. White lines show 95% bootstrap intervals.",body,height)
    roi = calculate_roi({})["year_by_year"]
    body = text(28,110,"Commercial scenario",17,BLUE)+text(285,110,"Local scenario",17,GREEN)
    for i,r in enumerate(roi):
        y=160+i*95
        body+=text(28,y+14,"Year "+str(i+1),20)
        for j,kind in enumerate(("cloud","local")):
            amount=r[kind+"_cumulative_eur"]
            length=amount/roi[-1]["cloud_cumulative_eur"]*510
            body+=rect(119,y-18+j*32,length,23,[BLUE,GREEN][j])
            body+=text(645,y+j*32,f"€{amount:,.2f}",19)
    save("roi_breakeven","Cumulative cost for 40 seats","Irish list price, assumed hardware and energy. No realized savings or security parity implied.",body,429)


if __name__ == "__main__":
    draw(json.loads((ROOT/"benchmarks/results.json").read_text()))
