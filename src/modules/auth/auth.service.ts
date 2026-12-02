import jwt, { type JwtPayload } from "jsonwebtoken";
import { pool } from "../../db";
import bcrypt from "bcrypt";
import config from "../../config";

const loginUserIntoDB = async (payload: {
  email: string;
  password: string;
}) => {
  // Check if the user exist -> Done
  // Check if the password match -> Done
  // Check if the user status  -> Done
  //  if pass all then generate jwt token -> Done

  const { email, password } = payload;

  const user = await pool.query(`SELECT * FROM users WHERE email=$1`, [email]);

  // console.log(user.rows[0])
  if (user.rowCount === 0) {
    throw new Error("Invalid credentials !!");
  }

  const matchPassword = await bcrypt.compare(password, user.rows[0].password);

  if (!matchPassword) {
    throw new Error("Invalid credentials !!");
  }

  if (!user.rows[0].is_active) {
    throw new Error("Access denied !!");
  }

  const jwtPayload = {
    id: user.rows[0].id,
    name: user.rows[0].name,
    email: user.rows[0].email,
    role: user.rows[0].role,
  };

  const accessToken = jwt.sign(jwtPayload, config.jwt_secret, {
    expiresIn: "1d",
  });
  const refreshToken = jwt.sign(jwtPayload, config.refresh_secret, {
    expiresIn: "10d",
  });

  return { accessToken, refreshToken, user: user.rows[0] };
};

const generateAccessToken = async (token: string) => {
  if (!token) {
    throw new Error("Unauthorized access !!")
  }

  const decode = jwt.verify(token as string, config.refresh_secret) as JwtPayload;

  // console.log(decode);

  const user = await pool.query(`SELECT * FROM users WHERE email=$1`, [
    decode.email,
  ]);

  // console.log(user.rows[0])
  if (user.rowCount === 0) {
   throw new Error( "User not found !!")
  }

  if (!user.rows[0].is_active) {
    throw new Error("Forbidden !!")
  }
  const jwtPayload = {
    id: user.rows[0].id,
    name: user.rows[0].name,
    email: user.rows[0].email,
    role: user.rows[0].role,
  };

  const accessToken = jwt.sign(jwtPayload, config.jwt_secret, {
    expiresIn: "1d",
  });
    return {accessToken};
};

export const authService = {
  loginUserIntoDB,
  generateAccessToken,
};
