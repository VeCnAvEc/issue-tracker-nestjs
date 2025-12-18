import {
    IsEmail,
    IsNotEmpty,
    IsString,
    MaxLength,
    MinLength,
} from "class-validator";

export class RegisterDto {
    @IsNotEmpty({ message: "Password is required" })
    @IsString({ message: "Password should be a string" })
    @MaxLength(255, { message: "Password must be at least 255 characters" })
    @MinLength(8, { message: "Password must be at least 8 characters" })
    password: string;
    @IsNotEmpty({ message: "Email is required" })
    @IsEmail({}, { message: "Incorrect email format" })
    email: string;
    @IsNotEmpty({ message: "Name is required" })
    @IsString({ message: "Name should be a string" })
    @MaxLength(50, { message: "Name should be at least 50 characters" })
    name: string;
}
