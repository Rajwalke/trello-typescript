import express, { Request, Response } from "express";
import {Pool} from 'pg';
import bcrypt from 'bcrypt';
import "dotenv/config";
import {z} from 'zod';
import signupSchema  from "./validation.js";
const app=express();
app.use(express.json());

const connectionPoll=new Pool({
    connectionString:Bun.env.DATABASE_URL
});

interface signup{
    username:string,
    email:string,
    password:string
}
// reaming 
// zod inout cvalidation
// password hasing 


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
    console.log(result);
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

app.listen(4000,()=>{
    console.log("Server started ");
})