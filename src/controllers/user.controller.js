import crypto from "crypto";
import { User } from "../models/user.model.js";
import { ApiError } from "../utils/ApiError.js";
import { ApiResponse } from "../utils/ApiResponse.js";
import { asyncHandler } from "../utils/asyncHandler.js";
import jwt from "jsonwebtoken";
import nodemailer from "nodemailer";
import { uploadImageToCloudinary } from "../utils/cloudinary.js";

const BASE_URL = process.env.CORS_ORIGIN;

// Options

const options = {
  httpOnly: true,
  secure: true,
};

// Access and refresh token generator
const generateAccessAndRefreshToken = async (userId) => {
  try {
    const user = await User.findById(userId);

    console.log("access token user :", user);

    const accessToken = await user.generateAccessToken();
    console.log("access token =>");
    const refreshToken = await user.generateRefreshToken();

    user.refreshToken = refreshToken;
    await user.save({
      validateBeforeSave: false,
    });

    return {
      accessToken,
      refreshToken,
    };
  } catch (error) {
    throw new ApiError(400, {}, "Something went wrong while generating tokens");
  }
};

const generateAccessToken = async function (userId) {
  const user = await User.findById(userId);

  if (!user) {
    throw new ApiError(400, {}, "User not found");
  }

  return jwt.sign(
    {
      _id: user._id,
      email: user.email,
      userName: user.userName,
      fullName: user.fullName,
    },
    process.env.ACCESS_TOKEN_SECRET,
    {
      expiresIn: process.env.ACCESS_TOKEN_EXPIRY,
    }
  );
};

// register user
export const registerUser = asyncHandler(async (req, res) => {
  console.log("register user");
  const { fullName, email, password } = req.body;

  console.log(req.body);

  if ([fullName, email, password].some((field) => field === "")) {
    throw new ApiError(400, "All fields are required !");
  }

  const userFound = await User.findOne({ email });

  // const userFound = await User.findOne({
  //   $or: [{ userName }, { email }],
  // });

  if (userFound) {
    throw new ApiError(409, "User with this email or user name already exits!");
  }

  //  const profileImageLocalPath = req.files?.profileImage[0].path

  //  if(!profileImageLocalPath){
  //   throw new ApiError(400, "Profile image is required!")
  //  }

  //  const profileImage = await uploadImageToCloudinary(profileImageLocalPath)

  //   if (!profileImage) {
  //     throw new ApiError(400, "Profile image is required!");
  //   }

  const newUser = await User.create({
    fullName,
    // userName,
    email,
    password,
    // profileImage : profileImage.url
  });

  const newlyCreatedUser = await User.findById(newUser._id).select("-password");

  console.log(newlyCreatedUser);

  if (!newlyCreatedUser) {
    throw new ApiError(
      500,
      "Something went wrong while registering the user !"
    );
  }

  return res
    .status(201)
    .json(
      new ApiResponse(201, newlyCreatedUser, "user created successfully", true)
    );
});

// login user
export const loginUser = asyncHandler(async (req, res) => {
  console.log("login route hit");
  const { userName, email, password } = req.body;

  if (!(userName || email)) {
    throw new ApiError(400, "User name or email is required !");
  }

  const userFound = await User.findOne({
    $or: [{ userName }, { email }],
  });

  if (!userFound) {
    throw new ApiError(404, "User with this user name or email not exists!");
  }

  const validatePassword = await userFound.isPasswordCorrect(password);

  if (!validatePassword) {
    throw new ApiError(401, "Invalid user credentials !");
  }

  const token = userFound.generateToken();

  // const { accessToken, refreshToken } = await generateAccessAndRefreshToken(
  //   userFound?._id
  // );

  const user = await User.findById(userFound?._id).select("-password");

  // const accessToken = await generateAccessToken(user._id);
  //  console.log(accessToken)

  // const loggedInUser = await User.findById(userFound._id).select("-password");

  //  console.log(loggedInUser)

  return res
    .status(200)
    .cookie("token", token, {
      httpOnly: true, // cannot be accessed by JS in browser
      secure: true, // true if using HTTPS
      sameSite: "none",
    })
    .json(new ApiResponse(200, { user }, "User logged in successfully", true));
});

// logout user
export const logoutUser = asyncHandler(async (req, res) => {
  const user = await User.findByIdAndUpdate(
    req.user._id,
    {
      $set: { refreshToken: "" },
    },
    {
      new: true,
    }
  );

  return res
    .status(200)
    .clearCookie("accessToken", options)
    .clearCookie("refreshToken", options)
    .json(new ApiResponse(200, {}, "Logout successfully", true));
});

// get user
export const getUser = asyncHandler(async (req, res) => {
  const user = await User.findById(req.user._id);

  return res
    .status(200)
    .json(
      new ApiResponse(200, user, "User data retrieved successfully!", true)
    );
});

// refresh token  ( in complete )
export const refreshAccessToken = asyncHandler(async (req, res) => {
  try {
    const inCommingRefreshToken =
      req.cookies?.refreshToken || req.body?.refreshToken;

    if (!inCommingRefreshToken) {
      throw new ApiError(401, "Invalid refreshToken");
    }

    const decodedToken = await jwt.verify(
      inCommingRefreshToken,
      process.env.REFRESH_TOKEN_SECRET
    );

    const userFound = await User.findById(decodedToken?._id);

    if (!userFound) {
      throw new ApiError(401, "Invalid refreshToken");
    }
  } catch (error) {}
});

export const forgotPassword = asyncHandler(async (req, res) => {
  console.log(req.body);
  const { email, userName } = req.body;

  if (!(userName || email)) {
    throw new ApiError(401, null, "User name or email is required ! ");
  }

  const user = await User.findOne({
    $or: [{ userName }, { email }],
  });

  if (!user) {
    throw new ApiError(
      401,
      {},
      "User does not exist with this user name or email !"
    );
  }

  console.log(user);

  const token = crypto.randomBytes(32).toString("hex");
  user.resetToken = token;
  user.resetTokenExpiry = Date.now() + 3600000; // 1 hour
  await user.save({
    validateBeforeSave: false,
  });

  const transporter = nodemailer.createTransport({
    service: "gmail",
    auth: {
      user: process.env.GMAIL,
      pass: process.env.APP_PASSWORD,
    },
  });

  const resetLink = `${BASE_URL}/reset-password/${token}`;

  transporter.sendMail({
    to: user?.email,
    subject: "Reset password",
    html: `<p>Click <a href="${resetLink}">here</a> to reset your password. Link is valid for 1 hour.</p>`,
  });

  return res
    .status(200)
    .json(new ApiResponse(200, {}, "Reset link send to your email", true));
});

export const resetPassword = asyncHandler(async (req, res) => {
  console.log(req.body);
  const { token } = req.params;
  const { password } = req.body;

  const user = await User.findOne({
    resetToken: token,
    resetTokenExpiry: {
      $gt: Date.now(),
    },
  });
  console.log("user", user);

  if (!user) {
    throw new ApiError(400, {}, "Invalid or expired token");
  }

  user.password = password;
  user.resetToken = undefined;
  user.resetTokenExpiry = undefined;
  await user.save({ validateBeforeSave: false });

  console.log("response");

  return res
    .status(200)
    .json(new ApiResponse(200, {}, "Password reset successfully", true));
});
