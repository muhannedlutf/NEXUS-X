import sys, json, socket, struct, threading, hashlib, time, os, subprocess, zipfile
from pathlib import Path
from PySide6.QtCore import Qt, QThread, Signal, QEvent, QTimer
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QPushButton, QLabel, QLineEdit, QComboBox, QTextEdit, QFileDialog, QMessageBox,
    QTabWidget, QTableWidget, QTableWidgetItem, QInputDialog, QFrame, QProgressBar,
    QSpinBox, QCheckBox, QFormLayout, QDialog, QGroupBox, QScrollArea, QToolButton)
from cyberhide import core, external_tools
from auth import AuthManager
from lab_tools import PasswordLab, FilePasswordCracker
import wordlist_generator as wg
import string
from malware_lab import analyze as advanced_malware_analyze
from network_lab.protocol import Packet, build_packet, parse_packet, aad_for
from network_lab.crypto_utils import encrypt_chunk, decrypt_chunk
from network_lab.config import DEFAULT_PORT, CHUNK_SIZE

APP_QSS = '''
QMainWindow, QWidget { background:#071019; color:#dce9f2; font-family:"Segoe UI"; }
QFrame#sidebar { background:#08131e; border-right:1px solid #183447; }
QFrame#panel { background:#0b1722; border:1px solid #183447; border-radius:14px; }
QLabel#brand { color:#5ee7ff; font-size:27px; font-weight:800; }
QLabel#subbrand { color:#718da2; font-size:11px; letter-spacing:2px; }
QLabel#section { color:#6e8da4; font-size:10px; font-weight:700; }
QLabel#title { color:#f1f8fc; font-size:26px; font-weight:800; }
QLabel#muted { color:#7592a6; }
QLabel#metric { color:#f1f8fc; font-size:23px; font-weight:800; }
QPushButton { text-align:left; background:#0e2636; border:1px solid #1d5269; border-radius:9px; padding:10px 15px; color:#dff8ff; font-weight:700; }
QPushButton:hover { background:#123449; border-color:#39c9ed; }
QPushButton#primary { background:#0b6d88; border-color:#24c9ef; }
QPushButton#danger { background:#55202a; border-color:#a94b5d; }
QLineEdit, QComboBox, QSpinBox { background:#07131d; border:1px solid #1b4053; border-radius:8px; padding:9px; color:#e5f6ff; }
QTextEdit, QTableWidget { background:#061019; border:1px solid #173647; border-radius:10px; color:#cfe5ef; }
QHeaderView::section { background:#0c202d; color:#75dff8; padding:8px; border:0; }
QProgressBar { background:#07131d; border:1px solid #183e50; border-radius:7px; text-align:center; color:#dff8ff; }
QProgressBar::chunk { background:#1598b9; border-radius:6px; }
QTabWidget::pane { border:0; }
QTabBar::tab { background:#08131e; color:#7693a7; padding:10px 18px; margin:2px; border-radius:8px; }
QTabBar::tab:selected { background:#103346; color:#65e6ff; border:1px solid #1b6179; }
QScrollArea { border:none; background:transparent; }
QScrollBar:vertical { background:#071019; width:11px; margin:2px; }
QScrollBar::handle:vertical { background:#1d5269; min-height:35px; border-radius:5px; }
QScrollBar::handle:vertical:hover { background:#39c9ed; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height:0px; }
QToolTip { background:#0a1822; color:#dff8ff; border:1px solid #236078; }
'''

class Worker(threading.Thread):
    """Background worker that never touches Qt widgets directly.

    Results/logs are marshalled back to the GUI thread through _ui().
    This avoids Qt signal/thread lifetime crashes during long UDP transfers.
    """
    def __init__(self, owner, fn, log_widget, progress_widget=None, result=None):
        super().__init__(daemon=True)
        self.owner = owner
        self.fn = fn
        self.log_widget = log_widget
        self.progress_widget = progress_widget
        self.result = result

    def run(self):
        def log(msg):
            self.owner._ui(lambda m=str(msg): self.owner._safe_append(self.log_widget, m))
        def prog(value):
            if self.progress_widget is not None:
                self.owner._ui(lambda v=int(value): self.owner._safe_progress(self.progress_widget, v))
        try:
            value = self.fn(log, prog)
            if self.result:
                self.owner._ui(lambda v=value: self.owner._safe_result(self.result, v))
        except Exception as exc:
            self.owner._ui(lambda e=str(exc): self.owner._safe_worker_error(self.log_widget, e))


class App(QMainWindow):
    def __init__(self):
        super().__init__(); self.setWindowTitle('NEXUS-X — Cyber Operations Console'); self.resize(1540,950)
        self.cm=core.CaseManager(); self.auth=AuthManager(); self.current_case=None; self.worker=None; self.session_user=None; self.send_stop_event=threading.Event(); self.login_closed=False; self.build(); self.login_closed = not self.login_dialog()
    def panel(self):
        f=QFrame(); f.setObjectName('panel'); return f
    def add_header(self, lay, title, subtitle):
        lay.addWidget(QLabel(title, objectName='title')); lay.addWidget(QLabel('Eng.Muhanned_Lutf', objectName='subbrand')); lay.addWidget(QLabel(subtitle, objectName='muted'))
    def password_row(self, label, parent=None):
        row=QHBoxLayout(); edit=QLineEdit(parent); edit.setEchoMode(QLineEdit.Password); edit.setMinimumHeight(40)
        eye=QToolButton(parent); eye.setText('👁'); eye.setCheckable(True); eye.setToolTip('Show / hide password'); eye.setMinimumSize(42,40)
        def toggle(checked):
            edit.setEchoMode(QLineEdit.Normal if checked else QLineEdit.Password)
        eye.toggled.connect(toggle); row.addWidget(edit,1); row.addWidget(eye); return row,edit

    def logbox(self, lay, height=220):
        o=QTextEdit(); o.setReadOnly(True); o.setMinimumHeight(height); lay.addWidget(o); return o
    def pick(self,parent,title='Select file'):
        p,_=QFileDialog.getOpenFileName(parent,title); return Path(p) if p else None
    def save(self,parent,title='Save file',filter='All files (*)'):
        p,_=QFileDialog.getSaveFileName(parent,title,filter=filter); return Path(p) if p else None
    def setlog(self,o,text): o.append(str(text))
    def login_dialog(self):
        from PySide6.QtWidgets import QDialog, QFormLayout
        d=QDialog(self); d.setWindowTitle("NEXUS-X — Secure Login"); d.setModal(True); d.setMinimumWidth(470)
        l=QVBoxLayout(d); self.add_header(l,"NEXUS-X","SECURE ACCESS • ADMIN APPROVED ACCOUNTS")
        form=QFormLayout(); u=QLineEdit(); form.addRow("Username",u); pwrow,pw=self.password_row("Password",d); form.addRow("Password",pwrow); l.addLayout(form)
        b=QPushButton("LOGIN"); b.setObjectName('primary'); reg=QPushButton("CREATE NEW ACCOUNT"); l.addWidget(b); l.addWidget(reg)
        info=QLabel("New accounts require Administrator approval before access.",objectName='muted'); l.addWidget(info); err=QLabel("",objectName='muted'); l.addWidget(err)
        def go():
            account=self.auth.authenticate(u.text().strip(),pw.text())
            if account and not account.get('blocked_reason'):
                self.session_user=account
                self._apply_session_ui()
                d.accept()
                return
            reason=(account or {}).get('blocked_reason')
            err.setText({'pending':'Account pending Administrator approval.','rejected':'Account registration was rejected by Administrator.','disabled':'Account is disabled.','bad':'Invalid username or password.'}.get(reason,'Invalid username or password.'))
        def register():
            rd=QDialog(d); rd.setWindowTitle('Create New Account'); rd.setMinimumWidth(440); rl=QVBoxLayout(rd)
            self.add_header(rl,'Create Account','Your account remains PENDING until an Administrator approves it.')
            rf=QFormLayout(); ru=QLineEdit(); rp_row,rp=self.password_row('Password',rd); rp2_row,rp2=self.password_row('Confirm Password',rd)
            rf.addRow('Username',ru);rf.addRow('Password',rp_row);rf.addRow('Confirm Password',rp2_row);rl.addLayout(rf)
            msg=QLabel('',objectName='muted');rl.addWidget(msg); submit=QPushButton('SUBMIT REQUEST');submit.setObjectName('primary');rl.addWidget(submit)
            def submit_req():
                if rp.text()!=rp2.text():msg.setText('Passwords do not match.');return
                try:
                    self.auth.register_request(ru.text(),rp.text(),'Analyst')
                    QMessageBox.information(rd,'Registration Submitted','Account created as PENDING. An Administrator must approve it before you can log in.')
                    rd.accept()
                except Exception as e:msg.setText(str(e))
            submit.clicked.connect(submit_req);rd.exec()
        b.clicked.connect(go); pw.returnPressed.connect(go); reg.clicked.connect(register)
        return d.exec()==QDialog.Accepted

    def build(self):
        root=QWidget(); self.setCentralWidget(root)
        outer=QHBoxLayout(root); outer.setContentsMargins(0,0,0,0); outer.setSpacing(0)

        # Navigation shell only: the actual tool pages below are intentionally unchanged.
        side=QFrame(); side.setObjectName('sidebar'); side.setMinimumWidth(315); side.setMaximumWidth(340)
        sl=QVBoxLayout(side); sl.setContentsMargins(16,20,16,16); sl.setSpacing(5)

        brand=QLabel('NEXUS-X',objectName='brand'); brand.setAlignment(Qt.AlignCenter)
        owner=QLabel('Eng.Muhanned_Lutf',objectName='subbrand'); owner.setAlignment(Qt.AlignCenter)
        sub=QLabel('CYBER SECURITY FRAMEWORK',objectName='muted'); sub.setAlignment(Qt.AlignCenter)
        sl.addWidget(brand); sl.addWidget(owner); sl.addWidget(sub); sl.addSpacing(14)

        # Keep the same tab/page order as V4. Sidebar is now independently scrollable.
        self.tabs=QTabWidget(); self.tabs.setTabPosition(QTabWidget.West); self.tabs.setDocumentMode(True); self.tabs.tabBar().hide()
        nav=[('COMMAND','Dashboard'),('HIDING','Metadata'),('HIDING','Text'),('HIDING','Image'),('HIDING','Audio'),('HIDING','Video'),('ANALYSIS','Stego Detection'),('NETWORK','Network'),('ANALYSIS','Forensics'),('ANALYSIS','Malware Lab'),('SECURITY','Password Lab'),('SECURITY','Wordlist'),('MANAGEMENT','Cases & Reports'),('INTEGRITY','Hashing'),('ADMIN','Users & Audit')]

        navbox=QWidget(); nlay=QVBoxLayout(navbox); nlay.setContentsMargins(0,0,0,0); nlay.setSpacing(5)
        self.nav_buttons=[]
        self.nav_section_labels=[]
        current_section=None
        for i,(sec,name) in enumerate(nav):
            if sec != current_section:
                current_section=sec
                lab=QLabel(sec,objectName='section'); lab.setMinimumHeight(24); nlay.addWidget(lab)
                self.nav_section_labels.append((sec,lab))
            b=QPushButton(f'{i+1:02d}   {name}'); b.setFlat(True); b.setMinimumHeight(43)
            b.setCursor(Qt.PointingHandCursor); b.setProperty('nav_index',i); b.setProperty('nav_section',sec)
            b.clicked.connect(lambda _,x=i:self.tabs.setCurrentIndex(x))
            self.nav_buttons.append((i,b)); nlay.addWidget(b)
        nlay.addStretch(1)

        scroll=QScrollArea(); scroll.setWidgetResizable(True); scroll.setFrameShape(QFrame.NoFrame); scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        scroll.setWidget(navbox); sl.addWidget(scroll,1)

        account_row=QHBoxLayout()
        self.account_label=QLabel('Not signed in',objectName='muted'); self.account_label.setWordWrap(True)
        logout=QPushButton('LOGOUT'); logout.setObjectName('danger'); logout.setMinimumHeight(38); logout.setCursor(Qt.PointingHandCursor)
        logout.clicked.connect(self.logout)
        account_row.addWidget(self.account_label,1); account_row.addWidget(logout)
        sl.addLayout(account_row)
        sl.addWidget(QLabel('LAB MODE • LOCAL/LAN',objectName='muted'))

        outer.addWidget(side); outer.addWidget(self.tabs,1)

        for title,fn in [('Dashboard',self.dashboard),('Metadata',self.metadata),('Text',self.text),('Image',self.image),('Audio',self.audio),('Video',self.video),('Stego Detection',self.stego_detection),('Network',self.network),('Forensics',self.forensics),('Malware Lab',self.malware),('Password Lab',self.password_lab),('Wordlist',self.wordlist),('Cases & Reports',self.cases),('Hashing',self.hashing),('Users & Audit',self.users_audit)]:
            w=QWidget(); self.tabs.addTab(w,title); fn(w)

        # Users & Audit is an Administrator-only surface.
        self.tabs.setTabVisible(14, False)
        self._apply_session_ui()

    def _apply_session_ui(self):
        account=self.session_user or {}
        role=account.get('role','')
        is_admin=(role=='Administrator')
        if hasattr(self,'account_label'):
            self.account_label.setText(f"{account.get('username','Unknown')}  •  {role or 'No role'}")
        if hasattr(self,'tabs'):
            allowed = set(self.auth.role_permissions(role)) if role else set()
            visible_by_section={}
            for i,b in self.nav_buttons:
                name=self.tabs.tabText(i)
                visible = (name == 'Users & Audit' and is_admin) or (name != 'Users & Audit' and (is_admin or name in allowed))
                b.setVisible(visible)
                self.tabs.setTabVisible(i, visible)
                sec=b.property('nav_section') or ''
                visible_by_section[sec]=visible_by_section.get(sec,False) or visible
            for sec,lab in getattr(self,'nav_section_labels',[]):
                lab.setVisible(bool(visible_by_section.get(sec,False)))
            if not is_admin and self.tabs.currentIndex()==14:
                self.tabs.setCurrentIndex(0)
            # If the current custom-role page is no longer allowed, return to Dashboard.
            if self.tabs.currentIndex() != 14 and not is_admin and self.tabs.tabText(self.tabs.currentIndex()) not in allowed:
                self.tabs.setCurrentIndex(0)

    def logout(self):
        # End the current UI session and return to the login dialog.
        self.session_user=None
        self.current_case=None
        self.hide()
        if self.login_dialog():
            self._apply_session_ui()
            self.show()
            self.raise_()
            self.activateWindow()
        else:
            self.close()

    def _record_case(self, module, operation, status='PASS', details='', paths=None, result=None):
        if not self.current_case:
            return
        try:
            safe_result = result
            if isinstance(result, dict):
                safe_result = {k:v for k,v in result.items() if k not in ('payload','content','raw')}
            self.cm.add_activity(self.current_case, module, operation, status, details, paths or [], safe_result)
        except Exception:
            pass

    def _refresh_case_detail(self):
        if hasattr(self, 'case_detail') and self.current_case:
            try:
                self.case_detail.setPlainText(json.dumps(self.cm.get(self.current_case), indent=2, ensure_ascii=False))
            except Exception as e:
                self.case_detail.setPlainText('ERROR: '+str(e))

    def dashboard(self,w):
        l=QVBoxLayout(w); l.setContentsMargins(28,26,28,26); self.add_header(l,'NEXUS-X','UNIFIED DIGITAL FORENSICS • STEGANOGRAPHY • NETWORK LAB')
        grid=QHBoxLayout()
        for a,b in [('14','CORE MODULES'),('3','NETWORK NODES'),('4','HASHES'),('2','PLATFORMS')]:
            p=self.panel(); q=QVBoxLayout(p); q.addWidget(QLabel(a,objectName='metric')); q.addWidget(QLabel(b,objectName='muted')); grid.addWidget(p)
        l.addLayout(grid); l.addSpacing(15)
        p=self.panel(); q=QVBoxLayout(p); q.addWidget(QLabel('SYSTEM STATUS',objectName='section')); o=self.logbox(q,360); o.setPlainText(json.dumps({'version':core.VERSION,'platform':core.platform_info(),'external_tools':core.external_tool_report(),'network':{'sender':True,'receiver':True,'analyzer':'analyzer_v2_1-1.py integrated logic'}},indent=2,ensure_ascii=False)); l.addWidget(p)
    def metadata(self,w):
        l=QVBoxLayout(w); l.setContentsMargins(28,26,28,26)
        self.add_header(l,'Metadata Intelligence','Full metadata inventory • complete verification • injection')
        r=QHBoxLayout()
        b=QPushButton('VIEW ALL METADATA'); v=QPushButton('VERIFY METADATA'); i=QPushButton('INJECT METADATA')
        b.setObjectName('primary'); v.setObjectName('primary')
        r.addWidget(b); r.addWidget(v); r.addWidget(i); r.addStretch(); l.addLayout(r)
        o=self.logbox(l,560)
        b.clicked.connect(lambda:self._metadata_view(w,o))
        v.clicked.connect(lambda:self._metadata_verify(w,o))
        i.clicked.connect(lambda:self._metadata_inject(w,o))

    def _metadata_view(self,w,o):
        p=self.pick(w,'Select file for metadata inspection')
        if not p:return
        try:
            result=core.read_all_metadata(p)
            rows=result.get('rows',[])
            lines=[f"BACKEND: {result.get('backend','Unknown')}",f"TOTAL FIELDS: {len(rows)}",'']
            for key,value,backend in rows:
                lines.append(f"[{backend}] {key} = {value}")
            o.setPlainText('\n'.join(lines));self._record_case('Metadata','View metadata','PASS',f'Viewed {len(rows)} metadata fields',[p],{'fields':len(rows),'backend':result.get('backend')});self._refresh_case_detail()
        except Exception as e:o.setPlainText('ERROR: '+str(e))

    def _metadata_verify(self,w,o):
        original=self.pick(w,'Select ORIGINAL / BEFORE file')
        if not original:return
        processed=self.pick(w,'Select PROCESSED / AFTER file')
        if not processed:return
        try:
            a=core.read_all_metadata(original); b=core.read_all_metadata(processed)
            volatile={'File:Name','File:Path','File:Created','File:Modified','File:Size'}
            amap={str(k):str(v) for k,v,_ in a.get('rows',[]) if str(k) not in volatile}; bmap={str(k):str(v) for k,v,_ in b.get('rows',[]) if str(k) not in volatile}
            keys=sorted(set(amap)|set(bmap)); changed=[]; added=[]; removed=[]
            for k in keys:
                if k not in amap: added.append({'field':k,'after':bmap[k]})
                elif k not in bmap: removed.append({'field':k,'before':amap[k]})
                elif amap[k]!=bmap[k]: changed.append({'field':k,'before':amap[k],'after':bmap[k]})
            ah=core.hashes(original); bh=core.hashes(processed)
            content_changed=ah['sha256']!=bh['sha256']
            meta_changed=bool(changed or added or removed)
            status='METADATA CHANGED' if meta_changed else ('CONTENT CHANGED — METADATA UNCHANGED' if content_changed else 'IDENTICAL')
            result={'status':status,
                    'original':str(original.resolve()),'processed':str(processed.resolve()),
                    'file_comparison':{'same_sha256':ah['sha256']==bh['sha256'],'original_size':original.stat().st_size,'processed_size':processed.stat().st_size,'content_changed':content_changed},
                    'metadata_comparison':{'original_fields':len(amap),'processed_fields':len(bmap),'changed_fields':changed,'added_fields':added,'removed_fields':removed,'total_changes':len(changed)+len(added)+len(removed)},
                    'backend_original':a.get('backend'),'backend_processed':b.get('backend')}
            lines=['METADATA VERIFICATION — ORIGINAL vs PROCESSED','',f"STATUS: {result['status']}",f"CONTENT CHANGED: {'YES' if result['file_comparison']['content_changed'] else 'NO'}",f"ORIGINAL SIZE: {result['file_comparison']['original_size']} bytes",f"PROCESSED SIZE: {result['file_comparison']['processed_size']} bytes",'']
            if changed:
                lines.append('CHANGED METADATA FIELDS:')
                lines += [f"• {x['field']} : {x['before']}  →  {x['after']}" for x in changed]
            if added:
                lines.append('ADDED METADATA FIELDS:'); lines += [f"• {x['field']} : {x['after']}" for x in added]
            if removed:
                lines.append('REMOVED METADATA FIELDS:'); lines += [f"• {x['field']} : {x['before']}" for x in removed]
            if not changed and not added and not removed:
                lines.append('NO METADATA FIELD CHANGES DETECTED. The file can still be content-modified (for example by LSB steganography) while its metadata remains unchanged.')
            o.setPlainText('\n'.join(lines)+'\n\n'+json.dumps(result,indent=2,ensure_ascii=False))
            self._record_case('Metadata','Compare original vs processed','PASS',f'Metadata comparison: {len(changed)+len(added)+len(removed)} field changes',[original,processed],result);self._refresh_case_detail()
            QMessageBox.information(w,'Metadata Verify',f"{result['status']}\n\nMetadata field changes: {result['metadata_comparison']['total_changes']}\nContent changed: {'YES' if result['file_comparison']['content_changed'] else 'NO'}")
        except Exception as e:o.setPlainText('ERROR: '+str(e))

    def _metadata_inject(self,w,o):
        p=self.pick(w,'Select source file — ANY FILE TYPE')
        if not p:return
        field,ok=QInputDialog.getText(w,'Metadata field','Field name:')
        if not ok or not field.strip():return
        val,ok=QInputDialog.getText(w,'Metadata value','Value:')
        if not ok:return
        d=self.save(w,'Output copy — injected metadata','All files (*)')
        if d:
            try:
                result=core.metadata_update(p,d,field,val)
                o.setPlainText(json.dumps(result,indent=2,ensure_ascii=False));self._record_case('Metadata','Inject metadata','PASS',f'Injected {field} into {p.name}',[p,d],result);self._refresh_case_detail()
            except Exception as e:o.setPlainText('ERROR: '+str(e))

    def text(self,w):
        l=QVBoxLayout(w); self.add_header(l,'Text Hiding','LSB + keyed encoding • reversible laboratory implementation.'); r=QHBoxLayout();h=QPushButton('HIDE TEXT');e=QPushButton('EXTRACT TEXT');r.addWidget(h);r.addWidget(e);r.addStretch();l.addLayout(r);o=self.logbox(l,500)
        def hide():
            p=self.pick(w,'Cover text');
            if not p:return
            s,ok=QInputDialog.getMultiLineText(w,'Secret message','Message:');
            if not ok:return
            k,ok=QInputDialog.getText(w,'Key','Key:');
            if ok:
                d=self.save(w,'Stego text');
                if d:
                    try:o.setPlainText(str(core.text_hide(p,s,k,d)));self._record_case('Text','Hide text','PASS',f'Output: {d.name}',[p,d]);self._refresh_case_detail()
                    except Exception as x:o.setPlainText('ERROR: '+str(x))
        def ext():
            p=self.pick(w,'Stego text');
            if not p:return
            k,ok=QInputDialog.getText(w,'Key','Key:');
            if ok:
                try:o.setPlainText(core.text_extract(p,k));self._record_case('Text','Extract text','PASS',f'Extracted from {p.name}',[p]);self._refresh_case_detail()
                except Exception as x:o.setPlainText('ERROR: '+str(x))
        h.clicked.connect(hide);e.clicked.connect(ext)
    def image(self,w):
        l=QVBoxLayout(w); self.add_header(l,'Image Steganography','UNIFIED LSB ENGINE • AES-GCM protected payload • capacity • integrity')
        info=QLabel('Technique: LSB only. Payload is encrypted before embedding. Supported carrier: PNG/BMP.',objectName='muted'); l.addWidget(info)
        r=QHBoxLayout(); h=QPushButton('HIDE FILE'); e=QPushButton('EXTRACT FILE'); d=QPushButton('DETECT'); c=QPushButton('CLEAR'); h.setObjectName('primary'); r.addWidget(h);r.addWidget(e);r.addWidget(d);r.addWidget(c);r.addStretch();l.addLayout(r);o=self.logbox(l,500)
        def hide():
            p=self.pick(w,'Cover image'); s=self.pick(w,'Secret file');
            if not p or not s:return
            k,ok=QInputDialog.getText(w,'Password','Password:',QLineEdit.Password); out=self.save(w,'Output image') if ok else None
            if out:
                try:o.setPlainText(str(core.image_lsb_hide(p,s.read_bytes(),out,k)));self._record_case('Image','LSB hide','PASS',f'Output: {out.name}',[p,s,out]);self._refresh_case_detail()
                except Exception as x:o.setPlainText('ERROR: '+str(x))
        def ext():
            p=self.pick(w,'Stego image');
            if not p:return
            k,ok=QInputDialog.getText(w,'Password','Password:',QLineEdit.Password); out=self.save(w,'Recovered secret') if ok else None
            if out:
                try:out.write_bytes(core.image_lsb_extract(p,k));o.setPlainText(str(out));self._record_case('Image','LSB extract','PASS',f'Recovered: {out.name}',[p,out]);self._refresh_case_detail()
                except Exception as x:o.setPlainText('ERROR: '+str(x))
        def detect():
            p=self.pick(w,'Image to analyze');
            if p:
                try:o.setPlainText(json.dumps(core.forensic_analyze(p,deep=True),indent=2,ensure_ascii=False))
                except Exception as x:o.setPlainText('ERROR: '+str(x))
        h.clicked.connect(hide);e.clicked.connect(ext);d.clicked.connect(detect);c.clicked.connect(lambda:(o.clear()))
    def audio(self,w):
        l=QVBoxLayout(w); self.add_header(l,'Audio Steganography','UNIFIED LSB ENGINE • WAV PCM • encrypted payload • integrity')
        l.addWidget(QLabel('Technique: LSB only. Use uncompressed PCM WAV for reliable recovery.',objectName='muted'))
        r=QHBoxLayout();h=QPushButton('HIDE FILE');e=QPushButton('EXTRACT FILE');d=QPushButton('ANALYZE');c=QPushButton('CLEAR');h.setObjectName('primary');r.addWidget(h);r.addWidget(e);r.addWidget(d);r.addWidget(c);r.addStretch();l.addLayout(r);o=self.logbox(l,500)
        def hide():
            p=self.pick(w,'PCM WAV');s=self.pick(w,'Secret file');
            if not p or not s:return
            k,ok=QInputDialog.getText(w,'Password','Password:',QLineEdit.Password);out=self.save(w,'Output WAV') if ok else None
            if out:
                try:o.setPlainText(str(core.audio_lsb_hide(p,s.read_bytes(),out,k)));self._record_case('Audio','LSB hide','PASS',f'Output: {out.name}',[p,s,out]);self._refresh_case_detail()
                except Exception as x:o.setPlainText('ERROR: '+str(x))
        def ext():
            p=self.pick(w,'Stego WAV');
            if not p:return
            k,ok=QInputDialog.getText(w,'Password','Password:',QLineEdit.Password);out=self.save(w,'Recovered secret') if ok else None
            if out:
                try:out.write_bytes(core.audio_lsb_extract(p,k));o.setPlainText(str(out));self._record_case('Audio','LSB extract','PASS',f'Recovered: {out.name}',[p,out]);self._refresh_case_detail()
                except Exception as x:o.setPlainText('ERROR: '+str(x))
        def ana():
            p=self.pick(w,'Audio file');
            if p:
                try:o.setPlainText(json.dumps(core.forensic_analyze(p,deep=True),indent=2,ensure_ascii=False))
                except Exception as x:o.setPlainText('ERROR: '+str(x))
        h.clicked.connect(hide);e.clicked.connect(ext);d.clicked.connect(ana);c.clicked.connect(o.clear)
    def video(self,w):
        l=QVBoxLayout(w); self.add_header(l,'Video Steganography','UNIFIED LSB ENGINE • lossless FFV1 output • encrypted payload • integrity')
        l.addWidget(QLabel('Technique: LSB only. The generated carrier uses lossless FFV1 to preserve embedded bits.',objectName='muted'))
        r=QHBoxLayout();h=QPushButton('HIDE FILE');e=QPushButton('EXTRACT FILE');d=QPushButton('ANALYZE');c=QPushButton('CLEAR');h.setObjectName('primary');r.addWidget(h);r.addWidget(e);r.addWidget(d);r.addWidget(c);r.addStretch();l.addLayout(r);o=self.logbox(l,500)
        def hide():
            p=self.pick(w,'Video');s=self.pick(w,'Secret file');
            if not p or not s:return
            k,ok=QInputDialog.getText(w,'Password','Password:',QLineEdit.Password);out=self.save(w,'Output video') if ok else None
            if out:
                try:o.setPlainText(str(core.video_lsb_hide(p,s.read_bytes(),out,k)));self._record_case('Video','LSB hide','PASS',f'Output: {out.name}',[p,s,out]);self._refresh_case_detail()
                except Exception as x:o.setPlainText('ERROR: '+str(x))
        def ext():
            p=self.pick(w,'Stego video');
            if not p:return
            k,ok=QInputDialog.getText(w,'Password','Password:',QLineEdit.Password);out=self.save(w,'Recovered secret') if ok else None
            if out:
                try:out.write_bytes(core.video_lsb_extract(p,k));o.setPlainText(str(out));self._record_case('Video','LSB extract','PASS',f'Recovered: {out.name}',[p,out]);self._refresh_case_detail()
                except Exception as x:o.setPlainText('ERROR: '+str(x))
        def ana():
            p=self.pick(w,'Video file');
            if p:
                try:o.setPlainText(json.dumps(core.forensic_analyze(p,deep=True),indent=2,ensure_ascii=False))
                except Exception as x:o.setPlainText('ERROR: '+str(x))
        h.clicked.connect(hide);e.clicked.connect(ext);d.clicked.connect(ana);c.clicked.connect(o.clear)
    def stego_detection(self,w):
        l=QVBoxLayout(w);self.add_header(l,'Stego Detection Center','Portable Python steganalysis for images, audio, video, text, archives, PDF, PE and unknown binary files. No external stego tools are required.')
        r=QHBoxLayout();scan=QPushButton('PYTHON QUICK SCAN');scan.setObjectName('primary');deep_scan=QPushButton('PYTHON DEEP STEGO ANALYSIS');strip=QPushButton('STRIP UNIVERSAL METADATA');clean=QPushButton('CREATE CLEAN COPY FROM ORIGINAL');c=QPushButton('CLEAR');
        for b in (scan,deep_scan,strip,clean,c): r.addWidget(b)
        r.addStretch();l.addLayout(r);o=self.logbox(l,520);self._stego_last=None
        def run_scan(deep_mode):
            p=self.pick(w,'Select file for '+('deep Python steganalysis' if deep_mode else 'Python steganalysis'))
            if not p:return
            for b in (scan,deep_scan,strip,clean): b.setEnabled(False)
            o.setPlainText(('RUNNING DEEP PYTHON STEGO ANALYSIS...\n' if deep_mode else 'RUNNING PYTHON QUICK STEGO SCAN...\n')+str(p)+'\n\nNo external executable will be called.')
            def job(log,prog):
                log('Reading file safely...'); prog(10)
                log('Identifying file structure and type...'); prog(25)
                log('Running generic entropy / LSB / signature checks...'); prog(45)
                res=core.stego_analyze(p,deep=deep_mode); prog(90)
                log('Compiling evidence and suspicion score...'); prog(100)
                return res
            def done(res):
                try:
                    o.setPlainText(json.dumps(res,indent=2,ensure_ascii=False,default=str))
                    self._stego_last=p; self._record_case('Stego Detection','Python Deep Analysis' if deep_mode else 'Python Quick Scan','PASS',f'{p.name}: score={res.get("suspicion_score",0)}',[p],res);self._refresh_case_detail()
                except Exception as e:o.setPlainText('ERROR RENDERING RESULT: '+str(e))
                finally:
                    for b in (scan,deep_scan,strip,clean): b.setEnabled(True)
            self._run_worker(job,o,None,done)
        def strip_meta():
            p=self.pick(w,'Select file with NEXUS-X Universal Metadata')
            if not p:return
            d=self.save(w,'Save cleaned copy','All files (*)')
            if not d:return
            try:
                res=core.strip_universal_metadata(p,d);o.setPlainText(json.dumps(res,indent=2,ensure_ascii=False));self._record_case('Stego Detection','Strip universal metadata','PASS',f'Stripped metadata from {p.name}',[p,d],res);self._refresh_case_detail()
            except Exception as e:QMessageBox.warning(w,'Strip Metadata',str(e))
        def clean_copy():
            suspicious=self._stego_last or self.pick(w,'Select suspicious/processed file')
            if not suspicious:return
            original=self.pick(w,'Select ORIGINAL clean file')
            if not original:return
            d=self.save(w,'Save repaired / clean copy','All files (*)')
            if not d:return
            try:
                import shutil; shutil.copy2(original,d)
                res={'status':'CLEAN COPY CREATED','source_original':str(original),'replaced_suspicious':str(suspicious),'output':str(d),'note':'The authoritative original is used; hidden LSB bits cannot safely be reconstructed by guessing.'}
                o.setPlainText(json.dumps(res,indent=2,ensure_ascii=False));self._record_case('Stego Detection','Create clean copy','PASS','Clean copy created from authoritative original',[suspicious,original,d],res);self._refresh_case_detail()
            except Exception as e:QMessageBox.warning(w,'Clean Copy',str(e))
        scan.clicked.connect(lambda:run_scan(False));deep_scan.clicked.connect(lambda:run_scan(True));strip.clicked.connect(strip_meta);clean.clicked.connect(clean_copy);c.clicked.connect(o.clear)
    def network(self,w):
        l=QVBoxLayout(w);self.add_header(l,'NETWORK LAB','SECURE NETWORK FILE TRANSFER V2 • SENDER / RECEIVER / ANALYZER');
        note=QLabel('Educational local/LAN lab. The Analyzer is based on analyzer_v2_1-1.py. No IDS/firewall bypass or evasion is implemented.',objectName='muted');l.addWidget(note)
        nt=QTabWidget(); l.addWidget(nt,1)
        s=QWidget(); self.network_sender(s); nt.addTab(s,'◉  SENDER')
        r=QWidget(); self.network_receiver(r); nt.addTab(r,'◉  RECEIVER')
        a=QWidget(); self.network_analyzer(a); nt.addTab(a,'◉  ANALYZER')
    def network_sender(self,w):
        l=QVBoxLayout(w);self.add_header(l,'Secure Sender','AES-256-GCM authenticated UDP transfer from the supplied lab.');
        row=QHBoxLayout(); self.send_file_label=QLabel('No file selected',objectName='muted'); b=QPushButton('SELECT FILE');b.clicked.connect(lambda:self._select_send(w));row.addWidget(self.send_file_label,1);row.addWidget(b);l.addLayout(row)
        f=QHBoxLayout();self.send_ip=QLineEdit('127.0.0.1');self.send_port=QSpinBox();self.send_port.setRange(1,65535);self.send_port.setValue(DEFAULT_PORT);self.send_pass=QLineEdit();self.send_pass.setEchoMode(QLineEdit.Password);f.addWidget(QLabel('Destination'));f.addWidget(self.send_ip);f.addWidget(QLabel('UDP Port'));f.addWidget(self.send_port);f.addWidget(QLabel('Password'));f.addWidget(self.send_pass);l.addLayout(f)
        action=QHBoxLayout(); self.send_btn=QPushButton('SEND FILE'); self.send_stop=QPushButton('STOP SENDING'); self.send_clear=QPushButton('CLEAR'); self.send_btn.setObjectName('primary'); self.send_stop.setObjectName('danger'); self.send_btn.setMinimumHeight(52); self.send_stop.setMinimumHeight(44); self.send_stop.setEnabled(False); self.send_btn.setMaximumWidth(220); self.send_btn.clicked.connect(lambda:self._send_start(w)); self.send_stop.clicked.connect(self._send_stop); self.send_clear.clicked.connect(self._clear_sender); action.addWidget(self.send_btn); action.addWidget(self.send_stop); action.addWidget(self.send_clear); action.addStretch(); l.addLayout(action)
        self.send_progress=QProgressBar(); l.addWidget(self.send_progress); self.send_stats=QLabel('Ready',objectName='muted'); l.addWidget(self.send_stats); self.send_log=self.logbox(l,300); self.send_path=None
    def _select_send(self,w):
        self.send_path=self.pick(w,'File to transmit');
        if self.send_path:self.send_file_label.setText(str(self.send_path))
    def _send_start(self,w):
        if not self.send_path or not self.send_pass.text():
            QMessageBox.warning(w,'Sender','Select a file and enter password.')
            return
        dst=self.send_ip.text().strip()
        if not dst:
            QMessageBox.warning(w,'Sender','Enter a destination IP/hostname.')
            return
        p=self.send_path; port=self.send_port.value(); pw=self.send_pass.text()
        self.send_stop_event.clear(); self.send_btn.setEnabled(False); self.send_stop.setEnabled(True); self.send_btn.setText('SENDING…'); self.send_progress.setValue(0)
        def job(log,prog):
            data=p.read_bytes(); digest=hashlib.sha256(data).digest(); name=p.name
            chunks=[data[i:i+CHUNK_SIZE] for i in range(0,len(data),CHUNK_SIZE)] or [b'']
            total=len(chunks); sid=struct.unpack('!Q',os.urandom(8))[0]
            sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
            try:
                sock.settimeout(10.0)
                log(f'Session: {sid}'); log(f'File: {name} | Size: {len(data)} bytes | Chunks: {total}')
                for seq,plain in enumerate(chunks):
                    if self.send_stop_event.is_set():
                        log('[STOP] Sending cancelled by user before next packet.')
                        return 'Transfer cancelled by user.'
                    template=Packet(0,sid,seq,total,len(data),name,plain,digest,b'',b'',b'')
                    aad=aad_for(template)
                    salt,nonce,tag,cipher=encrypt_chunk(pw,plain,aad)
                    raw=build_packet(Packet(0,sid,seq,total,len(data),name,cipher,digest,salt,nonce,tag))
                    sock.sendto(raw,(dst,port))
                    prog(int((seq+1)*100/total)); log(f'Packet {seq+1}/{total} | {len(raw)} bytes')
                return f'Transfer completed • {total} packets • SHA-256 {digest.hex()}'
            finally:
                sock.close()
        def send_done(x):
            self.send_stats.setText(str(x)); self.send_btn.setEnabled(True); self.send_stop.setEnabled(False); self.send_btn.setText('SEND FILE')
            status='PASS' if str(x).startswith('Transfer completed') else 'INFO'
            self._record_case('Network / Sender','Send file',status,str(x),[p],{'destination':dst,'port':port})
            self._refresh_case_detail()
        self.worker=Worker(self,job,self.send_log,self.send_progress,send_done)
        self.worker.start()

    def _send_stop(self):
        self.send_stop_event.set(); self.send_stop.setEnabled(False); self.send_btn.setEnabled(True); self.send_btn.setText('SEND FILE'); self.send_stats.setText('Stop requested'); self.send_log.append('[STOP] Send stop requested.')
    def _clear_sender(self):
        self.send_log.clear(); self.send_progress.setValue(0); self.send_stats.setText('Ready')

    def network_receiver(self,w):
        l=QVBoxLayout(w);self.add_header(l,'Secure Receiver','Authenticated reassembly with AES-GCM and SHA-256 integrity verification.');r=QHBoxLayout();self.recv_host=QLineEdit('0.0.0.0');self.recv_port=QSpinBox();self.recv_port.setRange(1,65535);self.recv_port.setValue(DEFAULT_PORT);self.recv_pass=QLineEdit();self.recv_pass.setEchoMode(QLineEdit.Password);r.addWidget(QLabel('Bind'));r.addWidget(self.recv_host);r.addWidget(QLabel('UDP Port'));r.addWidget(self.recv_port);r.addWidget(QLabel('Password'));r.addWidget(self.recv_pass);l.addLayout(r);rr=QHBoxLayout();self.recv_dir=QLineEdit(str(Path.cwd()/'received'));bd=QPushButton('OUTPUT DIR');bd.clicked.connect(lambda:self._choose_dir(self.recv_dir));rr.addWidget(self.recv_dir);rr.addWidget(bd);l.addLayout(rr)
        action=QHBoxLayout(); self.recv_btn=QPushButton('START RECEIVER'); self.recv_btn.setObjectName('primary'); self.recv_btn.setMinimumHeight(52); self.recv_btn.setMaximumWidth(220); self.recv_btn.clicked.connect(lambda:self._recv_start(w)); self.recv_stop=QPushButton('STOP RECEIVER'); self.recv_stop.setObjectName('danger'); self.recv_stop.setMinimumHeight(44); self.recv_stop.setEnabled(False); self.recv_stop.clicked.connect(self._recv_stop); self.recv_clear=QPushButton('CLEAR'); self.recv_clear.clicked.connect(lambda:self.recv_log.clear() if hasattr(self,'recv_log') else None); action.addWidget(self.recv_btn); action.addWidget(self.recv_stop); action.addWidget(self.recv_clear); action.addStretch(); l.addLayout(action)
        self.recv_log=self.logbox(l,300); self.recv_stop_event=threading.Event()
    def _choose_dir(self,e):
        p=QFileDialog.getExistingDirectory(self,'Select output directory');
        if p:e.setText(p)
    def _recv_start(self,w):
        if not self.recv_pass.text():
            QMessageBox.warning(w,'Receiver','Enter password.')
            return
        host=self.recv_host.text().strip() or '0.0.0.0'; port=self.recv_port.value(); pw=self.recv_pass.text(); out=self.recv_dir.text().strip() or str(Path.cwd()/'received')
        self.recv_stop_event.clear(); self.recv_btn.setEnabled(False); self.recv_btn.setText('RECEIVER RUNNING'); self.recv_stop.setEnabled(True)
        def job(log,prog):
            sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
            try:
                sock.bind((host,port))
            except OSError as exc:
                sock.close(); raise RuntimeError(f'Cannot bind Receiver to {host}:{port}: {exc}') from exc
            sock.settimeout(1.0); sessions={}
            try:
                log(f'Listening on {host}:{port}')
                while not self.recv_stop_event.is_set():
                    try:
                        raw,addr=sock.recvfrom(65535)
                    except socket.timeout:
                        continue
                    try:
                        packet=parse_packet(raw)
                    except Exception as exc:
                        log(f'[DROP] Invalid packet: {exc}'); continue
                    st=sessions.setdefault(packet.session_id,{'addr':addr,'total':packet.total,'size':packet.file_size,'name':packet.filename,'hash':packet.file_hash,'parts':{}})
                    if st['addr'] != addr:
                        log('[DROP] Session source mismatch'); continue
                    if (st['total'],st['size'],st['name'],st['hash']) != (packet.total,packet.file_size,packet.filename,packet.file_hash):
                        log('[DROP] Session metadata mismatch'); continue
                    try:
                        plain=decrypt_chunk(pw,packet.salt,packet.nonce,packet.tag,packet.chunk,aad_for(packet))
                    except Exception as exc:
                        log(f'[DROP] Authentication failed for packet {packet.sequence+1}: {exc}'); continue
                    st['parts'][packet.sequence]=plain
                    prog(int(len(st['parts'])*100/st['total'])); log(f'Packet {packet.sequence+1}/{packet.total} | {len(raw)} bytes | {addr[0]}:{addr[1]}')
                    if len(st['parts'])==st['total']:
                        try:
                            data=b''.join(st['parts'][i] for i in range(st['total']))
                        except KeyError:
                            log('[DROP] Missing packet sequence; waiting for retransmission.')
                            continue
                        if len(data)!=st['size'] or hashlib.sha256(data).digest()!=st['hash']:
                            log('[ERROR] Integrity check failed; file was NOT written.')
                            del sessions[packet.session_id]
                            continue
                        Path(out).mkdir(parents=True,exist_ok=True)
                        dest=Path(out)/(os.path.basename(st['name']) or 'recovered.bin')
                        dest.write_bytes(data)
                        log(f'[OK] Received and verified → {dest}')
                        log(f'[READY] Receiver remains active on {host}:{port}')
                        prog(100)
                        self._ui(lambda d=dest: (self._record_case('Network / Receiver','Receive file','PASS',f'Received and SHA-256 verified: {d.name}',[d],{'bind':host,'port':port}), self._refresh_case_detail()))
                        del sessions[packet.session_id]
                return 'Receiver stopped by user.'
            finally:
                sock.close()
        self.worker=Worker(self,job,self.recv_log,None,
                           lambda x:(self.recv_btn.setEnabled(True), self.recv_btn.setText('START RECEIVER'), self.recv_stop.setEnabled(False), self.recv_log.append(str(x))))
        self.worker.start()

    def _recv_stop(self):
        self.recv_stop_event.set(); self.recv_stop.setEnabled(False); self.recv_btn.setEnabled(True); self.recv_btn.setText('START RECEIVER'); self.recv_log.append('[STOP] Receiver stop requested.')
    def network_analyzer(self,w):
        l=QVBoxLayout(w);self.add_header(l,'Network Analyzer V2.1','Integrated from analyzer_v2_1-1.py: Scapy UDP capture, source/destination, length, delta and raw payload preview.');r=QHBoxLayout();self.an_iface=QComboBox();self._refresh_ifaces();self.an_port=QSpinBox();self.an_port.setRange(1,65535);self.an_port.setValue(DEFAULT_PORT);ref=QPushButton('REFRESH');ref.clicked.connect(self._refresh_ifaces);self.an_start=QPushButton('START CAPTURE');self.an_start.setObjectName('primary');self.an_start.setMinimumHeight(42);self.an_stop=QPushButton('STOP CAPTURE');self.an_stop.setObjectName('danger');self.an_stop.setMinimumHeight(42);self.an_stop.setEnabled(False);self.an_clear=QPushButton('CLEAR');r.addWidget(QLabel('Interface'));r.addWidget(self.an_iface,1);r.addWidget(QLabel('UDP Port'));r.addWidget(self.an_port);r.addWidget(ref);r.addWidget(self.an_start);r.addWidget(self.an_stop);r.addWidget(self.an_clear);l.addLayout(r)
        self.an_status=QLabel('Status: Ready',objectName='muted');l.addWidget(self.an_status);self.an_table=QTableWidget(0,7);self.an_table.setHorizontalHeaderLabels(['#','Source','Destination','Proto','Length','Delta','Payload (first 32B)']);self.an_table.horizontalHeader().setStretchLastSection(True);self.an_table.setAlternatingRowColors(True);l.addWidget(self.an_table,1);self.an_raw=self.logbox(l,170);self.an_count=0;self.an_last=None;self.an_running=False;self.an_start.clicked.connect(self._toggle_analyzer);self.an_stop.clicked.connect(self._stop_analyzer);self.an_clear.clicked.connect(self._clear_analyzer)
    def _refresh_ifaces(self):
        try:
            from scapy.all import get_if_list
            vals=get_if_list() or [''];self.an_iface.clear();self.an_iface.addItems(vals);pref=next((x for x in vals if 'loopback' in x.lower() or 'npcap' in x.lower()),vals[0]);self.an_iface.setCurrentText(pref)
        except Exception as e:self.an_iface.clear();self.an_iface.addItem('');self.an_status.setText('Scapy unavailable: '+str(e))
    def _toggle_analyzer(self):
        if self.an_running:self.an_running=False;self.an_start.setText('START CAPTURE');self.an_status.setText('Status: Stopped');return
        iface=self.an_iface.currentText().strip();port=self.an_port.value();
        if not iface:return
        self.an_running=True;self.an_start.setEnabled(False);self.an_stop.setEnabled(True);self.an_status.setText(f'Status: Capturing on [{iface}] | UDP/{port}');self._record_case('Network / Analyzer','Start capture','PASS',f'Interface: {iface}; UDP/{port}');self._refresh_case_detail()
        threading.Thread(target=self._capture_packets,args=(iface,port),daemon=True).start()
    def _capture_packets(self,iface,port):
        try:
            from scapy.all import sniff
            while self.an_running:sniff(iface=iface,filter=f'udp port {port}',timeout=1,store=False,prn=self._packet_callback)
        except Exception as e:self._ui(lambda:self._capture_failed(str(e)))
    def _capture_failed(self,msg):
        self.an_running=False;self.an_start.setEnabled(True);self.an_stop.setEnabled(False);self.an_status.setText('Capture error: '+msg)
    def _stop_analyzer(self):
        if self.an_running:
            self.an_running=False;self.an_start.setEnabled(True);self.an_stop.setEnabled(False);self.an_status.setText('Status: Stopped');self.an_raw.append('[STOP] Capture stopped.');self._record_case('Network / Analyzer','Stop capture','PASS',f'Packets captured: {self.an_count}');self._refresh_case_detail()
    def _packet_callback(self,packet):
        if not self.an_running:return
        from scapy.all import IP,IPv6,Raw
        now=time.perf_counter();delta='-' if self.an_last is None else f'{(now-self.an_last)*1000:.2f} ms';self.an_last=now;self.an_count+=1
        if IP in packet:src,dst=packet[IP].src,packet[IP].dst
        elif IPv6 in packet:src,dst=packet[IPv6].src,packet[IPv6].dst
        else:src,dst='?','?'
        payload=bytes(packet[Raw].load) if Raw in packet else b'';hexp=payload[:32].hex(' ');length=len(packet)
        self._ui(lambda:self._add_packet_row(self.an_count,src,dst,'UDP',length,delta,hexp))
    def _add_packet_row(self,*vals):
        r=self.an_table.rowCount();self.an_table.insertRow(r)
        for c,v in enumerate(vals):self.an_table.setItem(r,c,QTableWidgetItem(str(v)))
        if vals[-1]:self.an_raw.append(f'Packet {vals[0]} payload ({len(vals[-1].split())//2} bytes): {vals[-1]}')
    def _clear_analyzer(self):self.an_count=0;self.an_last=None;self.an_table.setRowCount(0);self.an_raw.clear()
    def _ui(self,fn):QApplication.instance().postEvent(self, _CallEvent(fn))
    def customEvent(self,e):
        if isinstance(e,_CallEvent):e.fn()
    def forensics(self,w):
        l=QVBoxLayout(w); self.add_header(l,'Forensics & Analysis','Portable Python forensic engine. All analysis is performed inside NEXUS-X without ExifTool, FFmpeg, FFprobe, Steghide, Binwalk, Foremost or Zsteg.')
        status=QLabel('',objectName='muted'); l.addWidget(status)
        top=QHBoxLayout(); internal=QPushButton('ANALYZE (PYTHON)'); deep=QPushButton('DEEP PYTHON FORENSICS'); refresh=QPushButton('PYTHON ENGINE STATUS'); clear=QPushButton('CLEAR')
        internal.setObjectName('primary'); deep.setObjectName('primary')
        for b in (internal,deep,refresh,clear): top.addWidget(b)
        top.addStretch(); l.addLayout(top)
        o=self.logbox(l,520)

        def render_status():
            status.setText('PYTHON FORENSIC ENGINE: READY • External executables are NOT required.'); return 'PYTHON FORENSIC ENGINE STATUS\n\nStego analysis: Python native\nFile identification: Python native\nMetadata: Python/Pillow/WAV/ZIP native fallbacks\nHashing: Python hashlib\nEntropy: Python statistical analysis\nStrings: Python extractor\nEmbedded-file detection: Python signatures\nPE/static indicators: Python byte analysis\n\nExternal tools: OPTIONAL / NOT USED BY FORENSICS'

        def refresh_status():
            o.setPlainText(render_status())

        def run_analysis(deep_mode):
            p=self.pick(w,'Select evidence file for '+('deep Python forensics' if deep_mode else 'Python analysis'))
            if not p:return
            internal.setEnabled(False); deep.setEnabled(False); refresh.setEnabled(False)
            o.setPlainText(('RUNNING DEEP PYTHON FORENSICS...\n' if deep_mode else 'RUNNING PYTHON ANALYSIS...\n') + str(p))

            def job(log, prog):
                log('Reading evidence and calculating baseline...')
                return core.forensic_analyze(p,deep=deep_mode)

            def done(res):
                try:
                    o.setPlainText(json.dumps(res,indent=2,ensure_ascii=False,default=str))
                    self._record_case('Forensics','Deep Python Forensics' if deep_mode else 'Python Analysis','PASS',f'Analyzed {p.name}',[p],res)
                    self._refresh_case_detail()
                except Exception as e:
                    o.setPlainText('ERROR RENDERING RESULT: '+str(e))
                finally:
                    internal.setEnabled(True); deep.setEnabled(True); refresh.setEnabled(True)

            self._run_worker(job,o,None,done)

        internal.clicked.connect(lambda:run_analysis(False)); deep.clicked.connect(lambda:run_analysis(True)); refresh.clicked.connect(refresh_status); clear.clicked.connect(o.clear)
        refresh_status()

    def malware(self,w):
        l=QVBoxLayout(w);self.add_header(l,'Malware Analysis Lab','Advanced defensive static analysis • no sample execution')
        r=QHBoxLayout();b=QPushButton('DEEP STATIC ANALYSIS');c=QPushButton('CLEAR');b.setObjectName('primary');r.addWidget(b);r.addWidget(c);r.addStretch();l.addLayout(r);o=self.logbox(l,520)
        def go():
            p=self.pick(w,'Sample');
            if p:
                try:
                        res=advanced_malware_analyze(p);o.setPlainText(json.dumps(res,indent=2,ensure_ascii=False));self._record_case('Malware Lab','Static analysis','PASS',f'Analyzed {p.name} without execution',[p],res);self._refresh_case_detail()
                except Exception as x:o.setPlainText('ERROR: '+str(x))
        b.clicked.connect(go);c.clicked.connect(o.clear)

    def password_lab(self,w):
        l=QVBoxLayout(w);self.add_header(l,'Password Cracker Lab','Select the target file directly. No hash input is required. Use only on files you own or are authorized to assess.')
        file_row=QHBoxLayout(); self.pcl_file=QLineEdit(); self.pcl_file.setPlaceholderText('Select password-protected ZIP or NEXUS-X LSB carrier…'); sel_file=QPushButton('SELECT TARGET FILE'); sel_file.setObjectName('primary'); file_row.addWidget(self.pcl_file,1); file_row.addWidget(sel_file); l.addLayout(file_row)
        info=QLabel('Supported: password-protected ZIP, NEXUS-X LSB image/audio/video/text. The tool auto-detects the target type.',objectName='muted');l.addWidget(info)
        wlrow=QHBoxLayout();self.pcl_wordlist=QLineEdit();self.pcl_wordlist.setPlaceholderText('Wordlist (.txt)');sel_wl=QPushButton('SELECT WORDLIST');gen_wl=QPushButton('OPEN WORDLIST GENERATOR');wlrow.addWidget(self.pcl_wordlist,1);wlrow.addWidget(sel_wl);wlrow.addWidget(gen_wl);l.addLayout(wlrow)
        act=QHBoxLayout();go=QPushButton('START FILE PASSWORD TEST');stop=QPushButton('STOP');clear=QPushButton('CLEAR');go.setObjectName('primary');stop.setObjectName('danger');stop.setEnabled(False);act.addWidget(go);act.addWidget(stop);act.addWidget(clear);act.addStretch();l.addLayout(act)
        prog=QProgressBar();l.addWidget(prog);self.pcl_status=QLabel('Ready',objectName='muted');l.addWidget(self.pcl_status);o=self.logbox(l,430);self.pcl_stop=threading.Event()
        def pick_file():
            p=self.pick(w,'Select target file')
            if p:self.pcl_file.setText(str(p));d=FilePasswordCracker.detect(p);self.pcl_status.setText('Detected: '+d.get('type','unknown')+' • '+('supported' if d.get('supported') else d.get('message','unsupported')))
        def pick_wl():
            p=self.pick(w,'Select wordlist')
            if p:self.pcl_wordlist.setText(str(p))
        def start():
            target=Path(self.pcl_file.text().strip()); wl=Path(self.pcl_wordlist.text().strip())
            if not target.is_file():QMessageBox.warning(w,'Password Lab','Select an existing target file.');return
            if not wl.is_file():QMessageBox.warning(w,'Password Lab','Select a wordlist (.txt).');return
            words=PasswordLab.load_wordlist(wl)
            if not words:QMessageBox.warning(w,'Password Lab','The wordlist is empty.');return
            diag=FilePasswordCracker.detect(target)
            if not diag.get('supported'):QMessageBox.warning(w,'Password Lab',diag.get('message','Unsupported target.'));return
            self.pcl_stop.clear();go.setEnabled(False);stop.setEnabled(True);prog.setValue(0);self.pcl_status.setText(f"Testing {diag.get('type','target')} • {len(words):,} candidates")
            def job(log,pr):
                def cb(n,word,speed):
                    pr(int(n*100/max(1,len(words))));log(f'{n:,}/{len(words):,} | {speed:.1f} words/s | {word}')
                return FilePasswordCracker.crack_file(target,words,self.pcl_stop,cb)
            def done(res):
                go.setEnabled(True);stop.setEnabled(False);prog.setValue(100 if res.get('success') else min(99,prog.value()));o.setPlainText(json.dumps(res,indent=2,ensure_ascii=False));self.pcl_status.setText(('PASSWORD FOUND: '+str(res.get('password'))) if res.get('success') else 'Password not found / stopped.')
                self._record_case('Password Lab','File password test','PASS' if res.get('success') else 'INFO',f"Target: {target.name}; type: {res.get('type')}; tested: {res.get('tested',0)}",[target,wl],res)
                self._refresh_case_detail()
            self.worker=Worker(self,job,o,prog,done);self.worker.start()
        sel_file.clicked.connect(pick_file);sel_wl.clicked.connect(pick_wl);gen_wl.clicked.connect(lambda:self.tabs.setCurrentIndex(11));go.clicked.connect(start);stop.clicked.connect(lambda:(self.pcl_stop.set(),stop.setEnabled(False),o.append('[STOP] Stop requested.')));clear.clicked.connect(lambda:(o.clear(),prog.setValue(0),self.pcl_status.setText('Ready')))

    def wordlist(self,w):
        l=QVBoxLayout(w);self.add_header(l,'Wordlist Generator','Full laboratory generator based on the supplied tool: Targeted Profile/CUPP style + Brute-Force/Mask/Crunch style + Leetspeak + preview/export.')
        mode=QHBoxLayout(); profile_btn=QPushButton('🎯 TARGETED PROFILE / CUPP');mask_btn=QPushButton('⚡ BRUTE-FORCE & MASK / CRUNCH');profile_btn.setObjectName('primary');mode.addWidget(profile_btn);mode.addWidget(mask_btn);mode.addStretch();l.addLayout(mode)
        stack=QTabWidget();stack.setTabPosition(QTabWidget.North);l.addWidget(stack,1)
        # Profile page
        pw=QWidget();pl=QVBoxLayout(pw);box=QFrame();box.setObjectName('panel');f=QFormLayout(box);fields={}
        for key,label in [('name','First Name'),('surname','Surname / Family'),('nick','Nickname'),('company','Company / Organization'),('dates','Important Dates / Years'),('keywords','Additional Keywords (comma separated)')]:
            e=QLineEdit(); e.setMinimumWidth(340); e.setMinimumHeight(42); e.setClearButtonEnabled(True); fields[key]=e; f.addRow(label,e)
        pl.addWidget(box);rules=QHBoxLayout();leet=QCheckBox('Enable Leetspeak substitutions');leet.setChecked(True);years=QCheckBox('Add common years and suffixes');years.setChecked(True);rules.addWidget(leet);rules.addWidget(years);rules.addStretch();pl.addLayout(rules);stack.addTab(pw,'Targeted Profile')
        # Mask page
        mw=QWidget();ml=QVBoxLayout(mw);mb=QFrame();mb.setObjectName('panel');mf=QFormLayout(mb);lower=QCheckBox('[a-z] lowercase');lower.setChecked(True);upper=QCheckBox('[A-Z] uppercase');digits=QCheckBox('[0-9] digits');special=QCheckBox('[!@#$] symbols');chars=QLineEdit();chars.setMinimumWidth(340);chars.setMinimumHeight(42);chars.setPlaceholderText('Optional custom charset');length=QSpinBox();length.setRange(1,8);length.setValue(4);prefix=QLineEdit();suffix=QLineEdit();prefix.setMinimumWidth(340);suffix.setMinimumWidth(340);prefix.setMinimumHeight(42);suffix.setMinimumHeight(42);mf.addRow(lower,upper);mf.addRow(digits,special);mf.addRow('Custom Charset',chars);mf.addRow('Length',length);mf.addRow('Prefix',prefix);mf.addRow('Suffix',suffix);ml.addWidget(mb);stack.addTab(mw,'Brute-Force / Mask')
        # result
        actions=QHBoxLayout();gen=QPushButton('🚀 START GENERATION');save=QPushButton('💾 SAVE WORDLIST (.txt)');send=QPushButton('💥 SEND TO PASSWORD LAB');clear=QPushButton('CLEAR');gen.setObjectName('primary');actions.addWidget(gen);actions.addWidget(save);actions.addWidget(send);actions.addWidget(clear);actions.addStretch();l.addLayout(actions);self.wl_status=QLabel('Ready',objectName='muted');l.addWidget(self.wl_status);o=self.logbox(l,380);self.generated=[]
        def generate():
            if stack.currentIndex()==0:
                prof={k:v.text() for k,v in fields.items()};prof['dates']=prof.get('dates','');words=wg.generate_targeted_wordlist(prof,use_leet=leet.isChecked(),add_years=years.isChecked(),limit=30000)
            else:
                charset=chars.text() if chars.text() else '';
                if not charset:
                    if lower.isChecked():charset+=string.ascii_lowercase
                    if upper.isChecked():charset+=string.ascii_uppercase
                    if digits.isChecked():charset+=string.digits
                    if special.isChecked():charset+='!@#$'
                if not charset:charset=string.ascii_lowercase+string.digits
                words=list(wg.generate_mask_wordlist(charset,length.value(),prefix.text(),suffix.text(),limit=20000))
            self.generated=words;o.setPlainText('\n'.join(words[:300])+('\n...\n' if len(words)>300 else '')+f'\nTOTAL: {len(words):,}');self.wl_status.setText(f'Generated {len(words):,} unique candidates.');self._record_case('Wordlist','Generate', 'PASS',f'Mode: {stack.tabText(stack.currentIndex())}; count: {len(words)}',[],{'count':len(words),'mode':stack.tabText(stack.currentIndex())});self._refresh_case_detail()
        def save_words():
            if not self.generated:return
            pth=self.save(w,'Save wordlist','Text (*.txt)')
            if pth: pth.write_text('\n'.join(self.generated)+'\n',encoding='utf-8');o.append(f'Saved: {pth}');self._record_case('Wordlist','Export','PASS',f'Generated {len(self.generated)} candidates',[pth],{'count':len(self.generated)});self._refresh_case_detail()
        def send_to_lab():
            if not self.generated:generate()
            tmp=Path.home()/'.cyberhide_x'/'generated_wordlist.txt';tmp.parent.mkdir(parents=True,exist_ok=True);tmp.write_text('\n'.join(self.generated)+'\n',encoding='utf-8');self.pcl_wordlist.setText(str(tmp));self.tabs.setCurrentIndex(10)
        gen.clicked.connect(generate);save.clicked.connect(save_words);send.clicked.connect(send_to_lab);clear.clicked.connect(lambda:(o.clear(),self.wl_status.setText('Ready'),setattr(self,'generated',[])))

    def cases(self,w):
        l=QVBoxLayout(w);self.add_header(l,'Cases & Reports','Full investigation workspace. Selecting a case loads its complete file details, metadata, hashes, tool activity, findings and generated reports.')
        top=QHBoxLayout();new=QPushButton('NEW CASE');add=QPushButton('ADD EVIDENCE');rep=QPushButton('GENERATE FULL REPORT');new.setObjectName('primary');rep.setObjectName('primary');top.addWidget(new);top.addWidget(add);top.addWidget(rep);top.addStretch();l.addLayout(top)
        split=QHBoxLayout();self.case_list=QTableWidget(0,3);self.case_list.setHorizontalHeaderLabels(['Case ID','Name','Created']);self.case_list.setMinimumWidth(460);self.case_list.horizontalHeader().setStretchLastSection(True);split.addWidget(self.case_list,0);self.case_detail=self.logbox(split,560);split.addWidget(self.case_detail,1);l.addLayout(split,1)
        def refresh():
            cases=self.cm.list();self.case_list.setRowCount(0)
            for c in cases:
                r=self.case_list.rowCount();self.case_list.insertRow(r);self.case_list.setItem(r,0,QTableWidgetItem(c['id']));self.case_list.setItem(r,1,QTableWidgetItem(c.get('name','')));self.case_list.setItem(r,2,QTableWidgetItem(c.get('created','')));
            if self.current_case:
                for r in range(self.case_list.rowCount()):
                    if self.case_list.item(r,0).text()==self.current_case:self.case_list.selectRow(r);break
                self._refresh_case_detail()
            elif cases:
                self.current_case=cases[0]['id'];self._refresh_case_detail()
        def select():
            r=self.case_list.currentRow()
            if r>=0:self.current_case=self.case_list.item(r,0).text();self._refresh_case_detail()
        def create():
            name,ok=QInputDialog.getText(w,'Case name','Name:')
            if ok and name.strip():self.current_case=self.cm.create(name.strip(),(self.session_user or {}).get('username',''));refresh()
        def evidence():
            if not self.current_case:QMessageBox.warning(w,'Case','Create/select a case first');return
            p=self.pick(w,'Add evidence file')
            if p:
                try:ev=self.cm.add_evidence(self.current_case,p);self.cm.add_activity(self.current_case,'Cases','Add evidence','PASS',f"Evidence added: {p.name}",[p],{'hashes':ev.get('hashes',{}),'metadata':ev.get('metadata',{})});refresh()
                except Exception as e:QMessageBox.warning(w,'Case',str(e))
        def report():
            if not self.current_case:QMessageBox.warning(w,'Case','Create/select a case first');return
            d=self.save(w,'Full Investigation Report','Text (*.txt)')
            if d:
                try:core.generate_report(self.cm.get(self.current_case),d);self.cm.add_activity(self.current_case,'Cases','Generate full report','PASS',f'Report exported: {d.name}',[d]);self._refresh_case_detail();QMessageBox.information(w,'Report','Full report generated successfully.')
                except Exception as e:QMessageBox.warning(w,'Report',str(e))
        self.case_list.itemSelectionChanged.connect(select);new.clicked.connect(create);add.clicked.connect(evidence);rep.clicked.connect(report);refresh()

    def users_audit(self,w):
        l=QVBoxLayout(w); self.add_header(l,'Users & Audit','Administrator control center • approval notifications • role assignment • custom permissions')
        info=QLabel('',objectName='muted'); l.addWidget(info)
        tabs=QTabWidget(); l.addWidget(tabs,1)

        # Users / approval notifications
        up=QWidget(); ul=QVBoxLayout(up)
        notice=QLabel('',objectName='metric'); ul.addWidget(notice)
        table=QTableWidget(0,5); table.setHorizontalHeaderLabels(['Username','Role','Status','Active','Requested'])
        table.horizontalHeader().setStretchLastSection(True); ul.addWidget(table,1)
        bar=QHBoxLayout()
        for text in ['APPROVE','REJECT','DISABLE','ENABLE','DELETE','CHANGE ROLE','CHANGE PASSWORD','ADD USER']:
            btn=QPushButton(text); bar.addWidget(btn); setattr(self,'ua_'+text.lower().replace(' ','_'),btn)
        self.ua_approve.setObjectName('primary'); self.ua_add_user.setObjectName('primary'); self.ua_delete.setObjectName('danger')
        ul.addLayout(bar); tabs.addTab(up,'USER REQUESTS & AUDIT')

        # Roles / permissions
        rp=QWidget(); rl=QVBoxLayout(rp)
        roles_table=QTableWidget(0,3); roles_table.setHorizontalHeaderLabels(['Role','Type','Allowed Modules']); roles_table.horizontalHeader().setStretchLastSection(True); rl.addWidget(roles_table,1)
        rbar=QHBoxLayout(); create_role=QPushButton('CREATE ROLE'); edit_role=QPushButton('EDIT PERMISSIONS'); delete_role=QPushButton('DELETE ROLE'); create_role.setObjectName('primary'); delete_role.setObjectName('danger')
        rbar.addWidget(create_role); rbar.addWidget(edit_role); rbar.addWidget(delete_role); rbar.addStretch(); rl.addLayout(rbar); tabs.addTab(rp,'ROLES & PERMISSIONS')

        def require_admin():
            if not self.session_user or self.session_user.get('role')!='Administrator':
                QMessageBox.warning(w,'Users & Audit','Administrator role required.'); return False
            return True
        def selected_user():
            r=table.currentRow(); return table.item(r,0).text() if r>=0 and table.item(r,0) else None
        def refresh_users():
            table.setRowCount(0); users=self.auth.list_users(); pending=sum(1 for v in users.values() if v.get('status')=='pending'); notice.setText(f'🔔 PENDING APPROVALS: {pending}    •    TOTAL ACCOUNTS: {len(users)}')
            for u,v in users.items():
                r=table.rowCount(); table.insertRow(r); vals=[u,v.get('role',''),v.get('status',''),str(v.get('active',False)),'YES' if v.get('status')=='pending' else '—']
                for c,val in enumerate(vals): table.setItem(r,c,QTableWidgetItem(val))
        def refresh_roles():
            roles=self.auth.list_roles(); roles_table.setRowCount(0)
            for name,data in roles.items():
                r=roles_table.rowCount(); roles_table.insertRow(r); roles_table.setItem(r,0,QTableWidgetItem(name)); roles_table.setItem(r,1,QTableWidgetItem('SYSTEM' if data.get('system') else 'CUSTOM')); perms='ALL MODULES' if '*' in data.get('permissions',[]) else ', '.join(data.get('permissions',[])); roles_table.setItem(r,2,QTableWidgetItem(perms))
        def approve_req():
            if require_admin() and (u:=selected_user()):
                try:self.auth.approve_user(u); refresh_users()
                except Exception as e:QMessageBox.warning(w,'Approve',str(e))
        def reject_req():
            if require_admin() and (u:=selected_user()): self.auth.reject_user(u); refresh_users()
        def disable_req():
            if require_admin() and (u:=selected_user()):
                try:self.auth.disable_user(u); refresh_users()
                except Exception as e:QMessageBox.warning(w,'Disable',str(e))
        def enable_req():
            if require_admin() and (u:=selected_user()): self.auth.enable_user(u); refresh_users()
        def delete_req():
            if require_admin() and (u:=selected_user()):
                try:self.auth.delete_user(u); refresh_users()
                except Exception as e:QMessageBox.warning(w,'Delete',str(e))
        def add_req():
            if not require_admin(): return
            u,ok=QInputDialog.getText(w,'New approved user','Username:');
            if not ok:return
            pw,ok=QInputDialog.getText(w,'New approved user','Password:',QLineEdit.Password);
            if not ok:return
            role,ok=QInputDialog.getItem(w,'Role','Role:',list(self.auth.list_roles().keys()),0,False)
            if ok:
                try:self.auth.add_user(u,pw,role);refresh_users()
                except Exception as e:QMessageBox.warning(w,'Add user',str(e))
        def change_role_req():
            if not require_admin(): return
            u=selected_user();
            if not u:return
            roles=list(self.auth.list_roles().keys()); current=table.item(table.currentRow(),1).text()
            idx=roles.index(current) if current in roles else 0
            role,ok=QInputDialog.getItem(w,'Change Role',f'Role for {u}:',roles,idx,False)
            if ok:
                try:self.auth.change_role(u,role);refresh_users()
                except Exception as e:QMessageBox.warning(w,'Role',str(e))
        def change_password_req():
            if not require_admin(): return
            u=selected_user()
            if not u: return
            pw,ok=QInputDialog.getText(w,'Change Password',f'New password for {u}:',QLineEdit.Password)
            if not ok: return
            if len(pw) < 6:
                QMessageBox.warning(w,'Password','Password must be at least 6 characters.')
                return
            confirm,ok=QInputDialog.getText(w,'Change Password','Confirm new password:',QLineEdit.Password)
            if not ok: return
            if pw != confirm:
                QMessageBox.warning(w,'Password','Passwords do not match.')
                return
            try:
                self.auth.change_password(u,pw); QMessageBox.information(w,'Password','Password changed successfully.')
            except Exception as e: QMessageBox.warning(w,'Password',str(e))
        self.ua_approve.clicked.connect(approve_req); self.ua_reject.clicked.connect(reject_req); self.ua_disable.clicked.connect(disable_req); self.ua_enable.clicked.connect(enable_req); self.ua_delete.clicked.connect(delete_req); self.ua_add_user.clicked.connect(add_req); self.ua_change_role.clicked.connect(change_role_req); self.ua_change_password.clicked.connect(change_password_req)

        def role_editor(existing=None):
            dlg=QDialog(w); dlg.setWindowTitle('Create Role' if existing is None else f'Edit Role — {existing}'); dlg.setMinimumWidth(520); dl=QVBoxLayout(dlg)
            form=QFormLayout(); name=QLineEdit(existing or ''); name.setEnabled(existing is None); form.addRow('Role Name',name); dl.addLayout(form)
            checks=[]; current=set(self.auth.role_permissions(existing)) if existing else set()
            box=QGroupBox('Allowed Modules'); grid=QVBoxLayout(box)
            modules=['Dashboard','Metadata','Text','Image','Audio','Video','Stego Detection','Network','Forensics','Malware Lab','Password Lab','Wordlist','Cases & Reports','Hashing']
            for m in modules:
                cb=QCheckBox(m); cb.setChecked(m in current or existing is None and m=='Dashboard'); checks.append(cb); grid.addWidget(cb)
            scroll=QScrollArea(); scroll.setWidgetResizable(True); inner=QWidget(); inner.setLayout(grid); scroll.setWidget(inner); dl.addWidget(scroll,1)
            save=QPushButton('SAVE ROLE'); save.setObjectName('primary'); dl.addWidget(save)
            def commit():
                try:
                    perms=[cb.text() for cb in checks if cb.isChecked()]
                    if existing:self.auth.update_role(existing,perms)
                    else:self.auth.create_role(name.text(),perms)
                    dlg.accept();refresh_roles();refresh_users();self._apply_session_ui()
                except Exception as e:QMessageBox.warning(dlg,'Role',str(e))
            save.clicked.connect(commit); dlg.exec()
        def create():
            if require_admin():role_editor()
        def edit():
            if not require_admin():return
            r=roles_table.currentRow(); role=roles_table.item(r,0).text() if r>=0 else None
            if role:
                try:role_editor(role)
                except Exception as e:QMessageBox.warning(w,'Role',str(e))
        def remove_role():
            if not require_admin():return
            r=roles_table.currentRow(); role=roles_table.item(r,0).text() if r>=0 else None
            if role:
                try:self.auth.delete_role(role);refresh_roles();refresh_users()
                except Exception as e:QMessageBox.warning(w,'Role',str(e))
        create_role.clicked.connect(create); edit_role.clicked.connect(edit); delete_role.clicked.connect(remove_role)
        refresh_users(); refresh_roles()

    def hashing(self,w):
        l=QVBoxLayout(w);self.add_header(l,'Hashing & Integrity','MD5 • SHA-1 • SHA-256 • SHA-512');b=QPushButton('HASH FILE');l.addWidget(b);o=self.logbox(l,520);b.clicked.connect(lambda:self._hash(w,o))
    def _hash(self,w,o):
        p=self.pick(w)
        if p:
            try:
                    res=core.hashes(p);o.setPlainText(json.dumps(res,indent=2));self._record_case('Hashing','Hash file','PASS',f'Hashes calculated for {p.name}',[p],res);self._refresh_case_detail()
            except Exception as e:o.setPlainText('ERROR: '+str(e))
    def _run_worker(self,fn,log,prog,result=None):
        self.worker=Worker(self,fn,log,prog,result)
        self.worker.start()
    def _safe_append(self,widget,text):
        try:
            if widget and not widget.isHidden(): widget.append(str(text))
        except RuntimeError:
            pass
    def _safe_progress(self,widget,value):
        try: widget.setValue(int(value))
        except RuntimeError: pass
    def _safe_result(self,callback,value):
        try: callback(value)
        except Exception as exc:
            self._safe_append(self.send_log if hasattr(self,'send_log') else None, 'GUI result error: '+str(exc))
    def _safe_worker_error(self,widget,error):
        self._safe_append(widget,'ERROR: '+error)
        if widget is getattr(self,'send_log',None):
            self.send_btn.setEnabled(True); self.send_btn.setText('SEND FILE'); self.send_stats.setText('Transfer failed')
        if widget is getattr(self,'recv_log',None):
            self.recv_btn.setEnabled(True); self.recv_btn.setText('START RECEIVER'); self.recv_stop.setEnabled(False)


class _CallEvent(QEvent):
    def __init__(self,fn):super().__init__(QEvent.User);self.fn=fn

if __name__=='__main__':
    app=QApplication(sys.argv); app.setStyle('Fusion'); app.setStyleSheet(APP_QSS); w=App()
    if w.login_closed or not w.session_user:
        sys.exit(0)
    w.show(); w.raise_(); w.activateWindow(); sys.exit(app.exec())
