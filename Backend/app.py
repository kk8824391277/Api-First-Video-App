from bson import ObjectId
from flask import Flask, request, jsonify
from flask_cors import CORS
from flask_pymongo import PyMongo
from flask_bcrypt import Bcrypt
from flask_jwt_extended import (
    JWTManager, create_access_token,
    jwt_required, get_jwt_identity
)
from dotenv import load_dotenv
from datetime import datetime, timedelta
import os

load_dotenv()

app = Flask(__name__)
CORS(app)
app.config["MONGO_URI"] = os.getenv("MONGO_URI")
app.config["JWT_SECRET_KEY"] = os.getenv("JWT_SECRET")

mongo = PyMongo(app)
bcrypt = Bcrypt(app)
jwt = JWTManager(app)


@app.route("/auth/signup", methods=["POST"])
def signup():
    data = request.json
    name = data["name"]
    email = data["email"]
    password = data["password"]

    if mongo.db.users.find_one({"email": email}):
        return jsonify({"msg": "Email already exists"}), 400

    hashed_pw = bcrypt.generate_password_hash(password).decode("utf-8")

    mongo.db.users.insert_one({
        "name": name,
        "email": email,
        "password": hashed_pw,
        "created_at": datetime.utcnow()
    })

    return jsonify({"msg": "User created"}), 201


@app.route("/auth/login", methods=["POST"])
def login():
    data = request.json
    user = mongo.db.users.find_one({"email": data["email"]})

    if not user or not bcrypt.check_password_hash(user["password"], data["password"]):
        return jsonify({"msg": "Invalid credentials"}), 401

    access_token = create_access_token(
        identity=str(user["_id"]),
        expires_delta=timedelta(days=1)
    )

    return jsonify({"token": access_token})


@app.route("/auth/me", methods=["GET"])
@jwt_required()
def me():
    user_id = get_jwt_identity()
    user = mongo.db.users.find_one({"_id":ObjectId(user_id)})

    return jsonify({
        "name": user["name"],
        "email": user["email"]
    })


@app.route("/dashboard", methods=["GET"])
@jwt_required()
def dashboard():
    videos = list(mongo.db.videos.find({"is_active": True}).limit(2))
    result = []

    for v in videos:
        result.append({
            "id": str(v["_id"]),
            "title": v["title"],
            "description": v["description"],
            "thumbnail": v["thumbnail_url"]
        })

    return jsonify(result)


@app.route("/video/<video_id>/stream", methods=["GET"])
@jwt_required()
def get_stream(video_id):
    video = mongo.db.videos.find_one({"_id": ObjectId(video_id)})

    if not video:
        return jsonify({"msg": "Video not found"}), 404

    youtube_id = video["youtube_id"]

    stream_url = f"https://www.youtube.com/embed/{youtube_id}?autoplay=1"

    return jsonify({"stream_url": stream_url})


if __name__ == "__main__":
    app.run(debug=True, use_reloader=False)

