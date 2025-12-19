import { IsEmail, IsNotEmpty, IsString, MinLength } from "class-validator";

export class LoginDto {
    @IsNotEmpty({ message: "Email is required" })
    @IsString({ message: "Email should be a string" })
    @IsEmail({}, { message: "Email should be a valid email" })
    email: string;
    @IsNotEmpty({ message: "Password is required" })
    @IsString({ message: "Password should be a string" })
    @MinLength(8, { message: "Password should be at least 8 characters" })
    password: string;
}
