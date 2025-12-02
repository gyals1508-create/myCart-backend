const express = require("express");
const router = express.Router();
const multer = require("multer");
const path = require("path");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const fs = require("fs");
const _ = require("lodash");

const User = require("../models/users");
const auth = require("../middleware/auth");

// 내 정보 조회
router.get("/me", auth, async (req, res) => {
  try {
    const user = await User.findById(req.user._id).select("-password");
    return res.send(user);
  } catch (err) {
    console.error("GET /me error:", err.message);
    res.status(500).json({ message: "Server error" });
  }
});

// multer 설정 (프로필 업로드)
const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    cb(null, "upload/profiles");
  },
  filename: (req, file, cb) => {
    const ext = path.extname(file.originalname);
    const filename = file.fieldname + "-" + Date.now() + ext;
    cb(null, filename);
    req.filename = filename;
  },
});
const upload = multer({ storage });

// 회원가입
router.post("/signup", upload.single("profilePic"), async (req, res) => {
  try {
    let { name, email, password, deliveryAddress } = req.body;
    email = email.trim().toLowerCase();

    let user = await User.findOne({ email });
    if (user) {
      // 이미 가입된 이메일이면, 방금 업로드된 프로필 이미지 삭제
      if (req.file) {
        const filePath = path.join("upload", "profiles", req.filename);
        try {
          fs.unlinkSync(filePath);
        } catch (e) {
          console.error("Failed to remove uploaded file:", e.message);
        }
      }
      return res.status(400).json({ message: "Email is already registered" });
    }

    user = new User({
      name,
      email,
      password,
      deliveryAddress,
      profilePic: req.file ? req.filename : "default.jpg",
    });

    const salt = await bcrypt.genSalt(10);
    user.password = await bcrypt.hash(password, salt);
    await user.save();

    const newUser = _.pick(user, [
      "_id",
      "name",
      "email",
      "profilePic",
      "isAdmin",
    ]);

    jwt.sign(
      newUser,
      process.env.JWTSECRET,
      { expiresIn: 3600 },
      (err, token) => {
        if (err) throw err;
        return res.status(201).json({ token, user: newUser });
      }
    );
  } catch (err) {
    console.error("POST /signup error:", err.message);
    res.status(500).json({ message: "Server error" });
  }
});

// 내 정보 수정 (이름, 배송지, 프로필 이미지)
router.put("/me", auth, upload.single("profilePic"), async (req, res) => {
  try {
    const { name, deliveryAddress } = req.body;
    const user = await User.findById(req.user._id);
    if (!user) return res.status(404).json({ message: "User not found" });

    if (name !== undefined) user.name = name;
    if (deliveryAddress !== undefined) user.deliveryAddress = deliveryAddress;

    if (req.file) {
      // 새 프로필 이미지를 업로드한 경우
      const oldFilename = user.profilePic;
      user.profilePic = req.filename;

      // 기존 프로필 파일 삭제 (기본 이미지가 아닐 때만)
      if (oldFilename && oldFilename !== "default.jpg") {
        const oldPath = path.join("upload", "profiles", oldFilename);
        fs.unlink(oldPath, (err) => {
          if (err) {
            console.error("Failed to remove old profile:", err.message);
          }
        });
      }
    }

    await user.save();

    const updatedUser = _.pick(user, [
      "_id",
      "name",
      "email",
      "profilePic",
      "deliveryAddress",
      "isAdmin",
    ]);

    return res.json(updatedUser);
  } catch (err) {
    console.error("PUT /me error:", err);
    res.status(500).json({ message: "Server error" });
  }
});

// 로그인
router.post("/login", async (req, res) => {
  try {
    let { email, password } = req.body;
    email = (email || "").trim().toLowerCase();

    console.log("LOGIN REQUEST email:", email);

    const user = await User.findOne({ email });
    console.log("  - user found:", !!user);

    if (!user) {
      return res.status(400).json({ message: "User not found" });
    }

    const isMatch = await bcrypt.compare(password, user.password);
    console.log("  - password match:", isMatch);

    if (!isMatch) {
      return res.status(400).json({ message: "Password incorrect" });
    }

    const newUser = _.pick(user, [
      "_id",
      "name",
      "email",
      "profilePic",
      "isAdmin",
    ]);

    jwt.sign(
      newUser,
      process.env.JWTSECRET,
      { expiresIn: 3600 },
      (err, token) => {
        if (err) throw err;
        return res.json({ token, user: newUser });
      }
    );
  } catch (err) {
    console.error("POST /login error:", err.message);
    res.status(500).json({ message: "Server error" });
  }
});

module.exports = router;
