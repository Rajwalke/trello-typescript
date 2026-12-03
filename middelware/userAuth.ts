import jwt from "jsonwebtoken";
import type { Request,Response,NextFunction } from "express";
interface AuthPayload {
    id: number;
}
const userMiddelare = async (req:Request, res:Response, next:NextFunction) => {
    const token = req.cookies.token;
    console.log(token);
    if (!token) {
        res.status(403).json({
            message: "Inavlide credentials!"
        });
        return;
    }
    // verify the token
    const verifyToken = jwt.verify(token, 'Raj@2004') as AuthPayload;
    console.log(verifyToken);
    if (!verifyToken) {
        res.status(403).json({
            message: "Something went wrong!"
        });
        return;
    }
    const userid = verifyToken?.id;
    req.userid = userid;
    next();

}

export default userMiddelare;