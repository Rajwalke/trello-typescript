import express, { Request, Response } from "express";
import {Pool} from 'pg';
import bcrypt from 'bcrypt';
import "dotenv/config";
import {signupSchema,signinSchema,createOrg}  from "./validation.js";
import jwt from "jsonwebtoken";
import userMiddelare from "../middelware/userAuth.js";
import cookieParser from "cookie-parser";

const app=express();
app.use(express.json());
app.use(cookieParser());

const connectionPoll=new Pool({
    connectionString:Bun.env.DATABASE_URL
});

interface signup{
    username:string,
    email:string,
    password:string
}
interface User {
    id: number;
    username: string;
    email: string;
    password: string;
}
app.post("/signup",async(req:Request<{},{},signup>,res:Response)=>{
    // const {username,email,password}=req.body;
    const result=signupSchema.safeParse(req.body);
    // console.log(result?.error?.issues[0]?.message);
    if(result.success===false){
        res.status(403).json({
            message:"validation error: "+result?.error?.issues[0]?.message
        });
        return;
    }
    // console.log(result);
    const {username,email,password}=result.data;

    try{
        // check whether user already exists
        const checkUserExist=await connectionPoll.query(`SELECT email FROM users WHERE email=$1;`,[email]);
        console.log(checkUserExist);
        if(checkUserExist.rowCount !==0){
            res.status(403).json({
                message:"User Already Exist ! Please Sign In "
            });
            return;
        }
        const hashPassword:string=await bcrypt.hash(password,10);

        const addUser=await connectionPoll.query(`INSERT INTO users (username,email,password) VALUES ($1,$2,$3) RETURNING id;`,[username,email,hashPassword]);
        console.log(addUser);
        res.json({
            message:"User Added"
        })
    }catch(err){
        const error=err as Error;
        res.status(403).json({
            message:"Something went wrong",
            errorMessage:error.message
        })
    }
    
})

app.post("/signin",async(req:Request,res:Response)=>{
    const result=signinSchema.safeParse(req.body);

    console.log("data",result);
    if(!result.success){
          res.status(403).json({
            message:"validation error: "+result?.error?.issues[0]?.message
        });
        return;
    }
    try{
         const{email,password}=result?.data;
        // check whether user is exist ?
        const checkUserIsExit=await connectionPoll.query<User>(
            `SELECT * from users WHERE email=$1`,[email]
        )
        if(checkUserIsExit.rowCount===0 || !checkUserIsExit?.rows[0]){
            res.status(403).json({
                message:'wrong email id or user not Exist ! Please Signup'
            });
            return;
        }

        console.log("user data",checkUserIsExit?.rows[0]);
        const hashPassword=checkUserIsExit?.rows[0].password;
        const checkPasswordIsValide=await bcrypt.compare(password,hashPassword);
        console.log(checkPasswordIsValide);
        if(!checkPasswordIsValide){
            res.status(403).json({
                message:"Wrong Password !"
            });
            return
        }
        const userId=checkUserIsExit?.rows[0]?.id;
        const token=jwt.sign({
            id:userId
        },"Raj@2004");
        res.cookie("token",token);
        res.json({
            message:checkUserIsExit.rows[0].username+" you are Signin sucessfully!"
        })
    }catch(err){
        const error=err as Error;
        res.status(403).json({

            message:"Somnething went wrong"+error.message
        })
    }

})
interface Org{
    orgName:string
}
app.post("/organisation",userMiddelare,async(req:Request<{},{},Org>,res:Response)=>{
    const result=createOrg.safeParse(req.body);
    const userid=req.userid;
    // console.log("userid",userid);
    try{
        if(!result.success){
          res.status(403).json({
            message:"validation error: "+result?.error?.issues[0]?.message
        });
        return;
        }
    const {orgName}=result.data;
    // console.log("OrgNam",orgName)
    // // check wheather the same org is cerated 
    const checkoRG=await connectionPoll.query(`
        SELECT orgName FROM org WHERE adminId=$1 AND orgName=$2         
        `,[userid,orgName]);
    // console.log("check org",checkoRG.rows[0]);
    if(checkoRG.rowCount===1){
        res.status(403).json({
            message:checkoRG.rows[0].orgname+" Organisation is alredy exist"
        });
        return;
    }
    const addOrg=await connectionPoll.query(
        `INSERT INTO org (orgName,adminId) VALUES ($1,$2) RETURNING id;`,
        [orgName,userid]
    )
    console.log("add org",addOrg);
    if(!addOrg.rowCount){
        res.status(403).json({
            message:"Something went wrong"
        });
        return;
    }
    res.json({
        message:"organisation added"
    });

    }catch(err){
        const error=err as Error;
        res.status(403).json({
            message:error.message
        })
    }

    
})
app.post("/check",userMiddelare,async(req,res)=>{
    res.json({
        message:'User auth'
    })
});
app.listen(4000,()=>{
    console.log("Server started ");
})