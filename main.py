from flask import Flask, request, jsonify, g
from datetime import datetime, timedelta
import os, json, random, jwt
from werkzeug.security import generate_password_hash, check_password_hash
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

app = Flask(__name__)
app.config["SECRET_KEY"] = "abcdefg"

limiter = Limiter(get_remote_address, app=app, default_limits=["100 per minute"])

USERS_FILE="users.json"
ROLES_FILE="roles.json"
MESSAGES_FILE="messages.json"

# ---------------- FILE ----------------

def load_file(path, default):
    if not os.path.exists(path): return default
    try:
        with open(path,"r",encoding="utf-8") as f:
            return json.load(f)
    except:
        return default

def save_file(path,data):
    with open(path,"w",encoding="utf-8") as f:
        json.dump(data,f,ensure_ascii=False,indent=4)

def load_users(): return load_file(USERS_FILE,{"users":{}})
def save_users(d): save_file(USERS_FILE,d)

def load_roles(): return load_file(ROLES_FILE,{"roles":{}})
def save_roles(d): save_file(ROLES_FILE,d)

def load_messages(): return load_file(MESSAGES_FILE,{"rooms":{}})
def save_messages(d): save_file(MESSAGES_FILE,d)

# ---------------- TOKEN ----------------

def create_token(username, role):
    payload={
        "username":username,
        "role":role,
        "exp":datetime.utcnow()+timedelta(days=7),
        "iat":datetime.utcnow()
    }
    return jwt.encode(payload,app.config["SECRET_KEY"],algorithm="HS256")

def verify_token(token):
    try:
        return jwt.decode(token,app.config["SECRET_KEY"],algorithms=["HS256"])
    except:
        return None

# ---------------- AUTH MIDDLEWARE ----------------

@app.before_request
def auth():
    protected=["/sendmessage","/deletemessage"]
    if request.path in protected:
        authh=request.headers.get("Authorization","")
        if not authh.startswith("Bearer "):
            return jsonify({"error":"token required"}),403
        token=authh.replace("Bearer ","")
        data=verify_token(token)
        if not data:
            return jsonify({"error":"invalid token"}),403
        g.username=data["username"]
        g.role=data["role"]

# ---------------- AUTH ----------------

@app.route("/reg",methods=["POST"])
@limiter.limit("5/minute")
def register():
    data=request.json or {}
    u=data.get("username")
    p=data.get("password")

    if not u or not p:
        return jsonify({"error":"missing"}),400

    users=load_users()
    roles=load_roles()

    if u in users["users"]:
        return jsonify({"error":"exists"}),400

    users["users"][u]={
        "username":u,
        "pass":generate_password_hash(p),
        "timestamp":datetime.now().isoformat()
    }

    roles["roles"][u]={"username":u,"role":"user"}

    save_users(users)
    save_roles(roles)

    return jsonify({"status":"registered"}),200

@app.route("/login",methods=["POST"])
@limiter.limit("10/minute")
def login():
    data=request.json or {}
    u=data.get("username")
    p=data.get("password")

    users=load_users()
    roles=load_roles()

    if u not in users["users"]:
        return jsonify({"error":"invalid"}),400

    if not check_password_hash(users["users"][u]["pass"],p):
        return jsonify({"error":"invalid"}),400

    role=roles["roles"].get(u,{"role":"user"})["role"]
    token=create_token(u,role)

    return jsonify({"token":token}),200

# ---------------- ROLES ----------------

@app.route("/admin/setrole",methods=["POST"])
def set_role():
    authh=request.headers.get("Authorization","")
    token=authh.replace("Bearer ","")
    data=verify_token(token)

    if not data or data["role"]!="admin":
        return jsonify({"error":"forbidden"}),403

    body=request.json or {}
    roles=load_roles()

    roles["roles"][body["username"]]={"username":body["username"],"role":body["role"]}
    save_roles(roles)

    return jsonify({"status":"updated"})

@app.route("/getrole/<username>")
def get_role(username):
    roles=load_roles()
    return jsonify(roles["roles"].get(username,{}))

# ---------------- CHAT ----------------

@app.route("/sendmessage",methods=["POST"])
def send_message():
    data=request.json or {}
    room=data.get("roomid")
    msg=data.get("message")

    if not room or not msg:
        return jsonify({"error":"missing"}),400

    messages=load_messages()

    m={
        "messageid":int(datetime.now().timestamp()*1000),
        "username":g.username,
        "role":g.role,
        "message":msg,
        "timestamp":datetime.now().isoformat()
    }

    messages["rooms"].setdefault(room,[]).append(m)
    save_messages(messages)

    return jsonify(m)

@app.route("/deletemessage",methods=["DELETE"])
def delete_message():
    data=request.json or {}
    room=data.get("roomid")
    mid=str(data.get("messageid"))

    messages=load_messages()

    for i,m in enumerate(messages["rooms"].get(room,[])):
        if str(m["messageid"])==mid:
            if m["username"]!=g.username and g.role!="admin":
                return jsonify({"error":"forbidden"}),403
            del messages["rooms"][room][i]
            save_messages(messages)
            return jsonify({"status":"deleted"})

    return jsonify({"error":"not found"}),404

@app.route("/messages/<room>")
def get_messages(room):
    page=max(1,int(request.args.get("page",1)))
    size=min(50,max(1,int(request.args.get("size",20))))

    messages=load_messages()
    data=messages["rooms"].get(room,[])

    s=(page-1)*size
    e=s+size

    return jsonify({"page":page,"size":size,"total":len(data),"messages":data[s:e]})

@app.route("/roomlist")
def roomlist():
    messages=load_messages()
    return jsonify({k:v[-1] if v else None for k,v in messages["rooms"].items()})

# ---------------- RUN ----------------

if __name__=="__main__":
    app.run(debug=True,port=5000)
