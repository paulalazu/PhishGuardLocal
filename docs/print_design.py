"""Vector artwork for the A0 stand and A4 visual annex. Run with reportlab and Liberation Sans."""
from pathlib import Path
import os
import json
from reportlab.pdfgen.canvas import Canvas
from reportlab.lib.pagesizes import A4, A0
from reportlab.lib.colors import HexColor
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont

HERE=Path(__file__).resolve().parent
M=json.loads((HERE.parent/"benchmarks/results.json").read_text())["models"]
fonts=Path(os.getenv("PG_FONT_DIR","/usr/share/fonts/truetype/liberation"))
for name,style in [("N","Regular"),("B","Bold")]:
    pdfmetrics.registerFont(TTFont(name,str(fonts/f"LiberationSans-{style}.ttf")))
ink="#0C2638"; teal="#006F67"; muted="#455E6B"; gray="#D3E0E1"
wash="#E8F4F0"; amber="#F7BA6D"; orange="#AB431A"; mint="#82E1C2"; white="#FFFFFF"
def start(file,size):
    global c
    c=Canvas(str(HERE/file),pagesize=size,pageCompression=1)
    c.setAuthor("PhishGuard Local");c.setTitle(file.replace("_"," ").split(".")[0])
    c.scale(size[0]/595,size[1]/842)
def box(x,y,w,h,color):
    c.setFillColor(HexColor(color));c.rect(x,842-y-h,w,h,fill=1,stroke=0)
def line(x,y,u,v,color=gray,width=.7):
    c.setLineWidth(width);c.setStrokeColor(HexColor(color));c.line(x,842-y,u,842-v)
def text(x,y,s,size=10,b=0,color=ink,align="L"):
    face="B" if b else "N"
    w=pdfmetrics.stringWidth(s,face,size)
    if align=="R":x-=w
    if align=="C":x-=w/2
    assert x>=0 and x+w<595 and y<842, (s,x+w)
    c.setFillColor(HexColor(color));c.setFont(face,size);c.drawString(x,842-y,s)
def para(x,y,w,s,size=10,leading=13,color=muted):
    row=""
    for word in s.split():
        t=(row+" "+word).strip()
        if pdfmetrics.stringWidth(t,"N",size)>w:
            text(x,y,row,size,0,color);row=word;y+=leading
        else:row=t
    text(x,y,row,size,0,color)
    return y
def circle(x,y,r,color):
    c.setFillColor(HexColor(color));c.circle(x,842-y,r,stroke=0,fill=1)
def end():
    c.showPage();c.save()

def chart(y,items,x0=169,x1=495,dy=23):
    for t in [0,.25,.50,.75,1]:
        x=x0+t*(x1-x0)
        text(x,y,f"{t:.0%}",8.5,0,muted,"C")
        line(x,y+6,x,y+dy*len(items)+4,gray,.5)
    for i,k in enumerate(items):
        m=M[k];l,r=m["f1_ci95"];value=m["overall"]["f1"]
        tint=teal if k=="tfidf" else orange if k=="tuned_url" else "#46677B"
        pos=lambda v:x0+(x1-x0)*v
        mid=y+(i+1)*dy-1
        text(32,mid+3.5,m["name"],10.3,1,tint)
        line(pos(l),mid,pos(r),mid,tint,1.8)
        for t in [l,r]:line(pos(t),mid-3,pos(t),mid+3,tint,1.2)
        circle(pos(value),mid,4.4,tint)
        text(562,mid+3.5,f"{value:.1%}",11,1,tint,"R")
def pipeline(y):
    for i,(top,bottom) in enumerate([("Message","IMAP or browser"),("Local analysis","Text and URLs"),("Review decision","Flag or pass"),("Local audit","Masked summary")]):
        x=32+i*137
        box(x,y,119,39,ink if i==1 else wash)
        text(x+59.5,y+16,top,10.2,1,white if i==1 else ink,"C")
        text(x+59.5,y+29,bottom,8.7,0,mint if i==1 else muted,"C")
        if i!=3:
            line(x+122,y+20,x+134,y+20,teal,1.1)
            for s in (-4,4):line(x+130,y+20+s,x+134,y+20,teal,1.1)
def poster():
    start("POSTER_A0.pdf",A0)
    box(0,0,595,154,ink)
    text(32,27,"PROJECT 16    /    INFORMATION TECHNOLOGY",9,1,mint)
    text(32,71,"PhishGuard Local",39,1,white)
    text(32,100,"Can a small local model beat a text filter?",17,1,white)
    text(33,131,"Paula LAZU    /    Grade 12    /    Orizont Lyceum    /    Moldova",10,0,mint)
    for i in range(4):
        x=456+i*7; y=36+i*8; col=["#225162","#307075","#428C87",mint][i]
        for a,b,u,v in [(x,y,x+82,y),(x+82,y,x+82,y+55),(x+82,y+55,x,y+55),(x,y+55,x,y),(x,y,x+41,y+29),(x+41,y+29,x+82,y)]:
            line(a,b,u,v,col,1.8)
    box(0,154,595,79,wash)
    for x,n,cap,col in [(32,"300","external emails",ink),(204,"92.7%","TF-IDF F1",teal),(388,"54.5%","QLoRA + entropy F1",orange)]:
        text(x,191,n,26,1,col);text(x,214,cap,11.5,1,ink)
    text(32,263,"The simpler filter caught 83 more phishing messages.",17.5,1)
    para(32,282,530,"TF-IDF missed four attacks and raised 19 false alarms. Adapted Qwen with URL entropy missed 87 and raised 18. The original target was a gain of more than ten F1 points.",11,14)
    text(32,325,"01    /    PHISHING F1",10,1,teal)
    text(562,325,"Dots show F1. Lines show 95% bootstrap intervals.",9.1,0,muted,"R")
    chart(346,["rules","tfidf","hybrid","base","tuned","tuned_url"],dy=21)
    line(32,489,562,489)
    text(32,512,"02    /    LOCAL PROCESSING",10,1,teal)
    pipeline(525)
    text(32,591,"What was tested",14,1)
    text(311,591,"What entropy changed",14,1)
    para(32,609,245,"The test used 150 phishing messages and 150 legitimate messages from separate public archives. All methods received the same neutral authentication results.",10.2,13)
    para(32,673,249,"Qwen2.5 1.5B learned from 36 synthetic examples in three languages. The Q4_K_M model ran locally on a CPU. The combined method averaged 1.63 seconds per email.",10.2,13)
    para(311,609,245,"Adding a flag for high host and path entropy caught 13 extra attacks and introduced seven extra false alarms. The net F1 gain over adapted Qwen alone was 7.2 points.",10.2,13)
    para(311,673,249,"At 40 seats the three-year budget was €490 locally versus €2,491 in reference licenses. Different coverage and unpriced review time limit the comparison.",10.2,13)
    box(0,733,595,109,ink)
    text(32,757,"Next test    /    Independently labeled school mail",14,1,mint)
    para(32,776,531,"Archive age and origin differ by class. Translations of 24 messages cannot establish performance on native Romanian or Russian mail. No participants were tested.",10.2,13,white)
    text(32,815,"Nazario (2017)   •   Apache SpamAssassin (2003)   •   Dettmers et al. (2023)   •   Qwen Team (2024)",8.6,0,mint)
    end()

def annex():
    start("VISUAL_ANNEX.pdf",A4)
    box(0,0,595,92,ink)
    text(32,25,"ANEXA 2     /     VISUAL ANNEX                                    PAULA LAZU     /     ORIZONT LYCEUM",9,1,mint)
    text(32,55,"PhishGuard Local",24,1,white)
    text(32,76,"External archive test    •    150 phishing and 150 legitimate emails    •    22 December 2026",10,0,white)
    text(32,120,"1   /   F1 and 95% bootstrap intervals",15,1)
    chart(140,list(M),dy=19)
    text(32,319,"The adapted model with entropy trailed TF-IDF by 38.2 points (95% interval −46.6 to −30.3).",10,1,teal)
    text(32,349,"2   /   Errors and processing time",15,1)
    xs=[230,275,320,365,458,550]
    box(32,362,531,21,ink)
    text(40,376,"Method",9.4,1,white)
    for x,s in zip(xs,["TP","FP","TN","FN","Mean ms","p95 ms"]):text(x,376,s,9.4,1,white,"R")
    for i,(k,v) in enumerate(M.items()):
        y=383+i*19
        if i%2:box(32,y,531,19,wash)
        text(40,y+13,v['name'],9.2,k in ('tfidf','tuned_url'))
        for x,n in zip(xs,[str(v['overall'][k]) for k in ('tp','fp','tn','fn')]+[f'{v[key]:,.2f}' for key in ('mean_ms','p95_ms')]):
            text(x,y+13,n,9.5,0,ink,"R")
    text(32,554,"TP and TN are correct classifications. FP counts false alarms and FN counts missed attacks.",9.5,0,muted)
    text(32,568,"Shared CPU, warm model. Combined times add URL feature extraction to the recorded call.",9.5,0,muted)
    text(32,598,"3   /   Paired language check",15,1)
    for i,(lang,title) in enumerate([("en","English"),("ro","Romanian"),("ru","Russian")]):
        x=32+181*i
        text(x,620,title,10.7,1,teal)
        for j,k in enumerate(["tfidf","tuned_url"]):
            text(x,636+j*15,M[k]["name"],9.5,0,ink)
            text(x+157,636+j*15,f'{M[k]["paired"][lang]["f1"]:.1%}',9.5,1,ink,"R")
    para(32,673,528,"All three columns use the same 24 source messages. RO and RU are machine translations. One Russian output showed severe repetition. These exploratory F1 values do not increase the test size.",9.5,12)
    text(32,716,"4   /   Local workflow",15,1)
    pipeline(729)
    para(32,788,530,"Data from José Nazario’s phishing-2017 archive and Apache SpamAssassin easy ham (2003). Archive and year vary with class. The paired bootstrap used 2,000 draws. See the research paper for the protocol.",9.3,12)
    end()

if __name__=="__main__":
    poster()
    annex()
