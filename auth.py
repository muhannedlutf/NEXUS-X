import json, hashlib, secrets
from pathlib import Path

class AuthManager:
    def __init__(self, path=None):
        self.path=Path(path or Path.home()/'.cyberhide_x'/'users.json')
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not self.path.exists():
            self._save({'users':{
                'admin': {'password_hash': self.hash_password('admin123'), 'role':'Administrator', 'active':True, 'status':'approved'},
                'analyst': {'password_hash': self.hash_password('analyst123'), 'role':'Analyst', 'active':True, 'status':'approved'}
            }})
        else:
            self._migrate()

    @staticmethod
    def hash_password(password):
        salt=secrets.token_bytes(16)
        dk=hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 300_000)
        return 'pbkdf2_sha256$300000$'+salt.hex()+'$'+dk.hex()

    @staticmethod
    def verify_password(password, stored):
        try:
            alg,it,salt_hex,dk_hex=stored.split('$',3)
            calc=hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(salt_hex), int(it))
            return secrets.compare_digest(calc.hex(), dk_hex)
        except Exception:return False

    def _load(self): return json.loads(self.path.read_text(encoding='utf-8'))
    def _save(self,x): self.path.write_text(json.dumps(x,indent=2,ensure_ascii=False),encoding='utf-8')

    def _migrate(self):
        x=self._load(); changed=False
        for u,v in x.get('users',{}).items():
            if 'status' not in v:
                v['status']='approved' if v.get('active') else 'disabled'; changed=True
            if 'active' not in v:
                v['active']=v.get('status')=='approved'; changed=True
        if 'roles' not in x:
            x['roles']={'Administrator': {'permissions':['*'],'system':True}, 'Analyst': {'permissions':list(self.DEFAULT_PERMISSIONS),'system':True}}; changed=True
        if changed:self._save(x)

    def authenticate(self,user,password):
        u=self._load()['users'].get(user)
        if not u or not self.verify_password(password,u.get('password_hash','')): return None
        if u.get('status')=='pending': return {'blocked_reason':'pending','username':user}
        if u.get('status')=='rejected': return {'blocked_reason':'rejected','username':user}
        if u.get('status')!='approved' or not u.get('active'): return {'blocked_reason':'disabled','username':user}
        return dict(u,username=user)

    def list_users(self): return self._load()['users']

    def register_request(self,user,password,role='Analyst'):
        user=user.strip()
        if not user or len(user)<3: raise ValueError('Username must be at least 3 characters.')
        if len(password)<6: raise ValueError('Password must be at least 6 characters.')
        x=self._load()
        if user in x['users']: raise ValueError('Username already exists.')
        x['users'][user]={'password_hash':self.hash_password(password),'role':role,'active':False,'status':'pending'}
        self._save(x)

    def add_user(self,user,password,role='Analyst'):
        self.register_request(user,password,role)
        self.approve_user(user,role)

    def approve_user(self,user,role=None):
        x=self._load(); u=x['users'][user]
        u['status']='approved';u['active']=True
        if role:u['role']=role
        self._save(x)

    def reject_user(self,user):
        x=self._load();u=x['users'][user];u['status']='rejected';u['active']=False;self._save(x)

    def disable_user(self,user):
        x=self._load();u=x['users'][user];u['status']='disabled';u['active']=False;self._save(x)

    def enable_user(self,user):
        x=self._load();u=x['users'][user];u['status']='approved';u['active']=True;self._save(x)

    def delete_user(self,user):
        x=self._load()
        if user not in x['users']: return
        # Deletion is protected by the CURRENT ROLE, not by username.
        # An Administrator account must first be changed to another role before it can be deleted.
        if x['users'][user].get('role') == 'Administrator':
            raise ValueError('Administrator accounts cannot be deleted. Change the account role first.')
        del x['users'][user]
        self._save(x)

    DEFAULT_PERMISSIONS = [
        'Dashboard','Metadata','Text','Image','Audio','Video','Stego Detection','Network',
        'Forensics','Malware Lab','Password Lab','Wordlist','Cases & Reports','Hashing'
    ]

    def list_roles(self):
        x=self._load()
        roles=x.get('roles') or {
            'Administrator': {'permissions':['*'],'system':True},
            'Analyst': {'permissions':list(self.DEFAULT_PERMISSIONS),'system':True}
        }
        if 'roles' not in x:
            x['roles']=roles; self._save(x)
        return roles

    def create_role(self, role, permissions):
        role=role.strip()
        if not role or len(role)<2: raise ValueError('Role name must be at least 2 characters.')
        x=self._load(); roles=self.list_roles()
        if role in roles: raise ValueError('Role already exists.')
        allowed=[p for p in permissions if p in self.DEFAULT_PERMISSIONS]
        roles[role]={'permissions':allowed,'system':False}; x['roles']=roles; self._save(x)

    def update_role(self, role, permissions):
        x=self._load(); roles=self.list_roles()
        if role not in roles: raise ValueError('Role not found.')
        if roles[role].get('system'): raise ValueError('System roles cannot be edited.')
        roles[role]['permissions']=[p for p in permissions if p in self.DEFAULT_PERMISSIONS]
        x['roles']=roles; self._save(x)

    def delete_role(self, role):
        x=self._load(); roles=self.list_roles()
        if role not in roles: return
        if roles[role].get('system'): raise ValueError('System roles cannot be deleted.')
        for u in x.get('users',{}).values():
            if u.get('role')==role: u['role']='Analyst'
        del roles[role]; x['roles']=roles; self._save(x)

    def change_role(self, user, role):
        x=self._load(); roles=self.list_roles()
        if user not in x['users']: raise ValueError('User not found.')
        if role not in roles: raise ValueError('Role not found.')
        # Every account, including the original admin account, may change role.
        x['users'][user]['role']=role; self._save(x)

    def role_permissions(self, role):
        roles=self.list_roles(); data=roles.get(role)
        if not data: return []
        if '*' in data.get('permissions',[]): return list(self.DEFAULT_PERMISSIONS)
        return list(data.get('permissions',[]))

    def change_password(self,user,password):
        if len(password) < 6: raise ValueError('Password must be at least 6 characters.')
        x=self._load()
        if user not in x['users']: raise ValueError('User not found.')
        x['users'][user]['password_hash']=self.hash_password(password)
        self._save(x)
