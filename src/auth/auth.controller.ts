import {
    Body,
    Controller,
    HttpCode,
    HttpStatus,
    Post,
    Req,
    Res,
} from "@nestjs/common";
import { AuthService } from "./auth.service";
import { RegisterDto } from "./dto/register.dto";
import type { Request, Response } from "express";
import { LoginDto } from './dto/login.dto';

@Controller("auth")
export class AuthController {
    constructor(private readonly authService: AuthService) {}

    @Post("refresh")
    @HttpCode(HttpStatus.OK)
    async refresh(
        @Req() req: Request,
        @Res({ passthrough: true }) res: Response,
    ) {
        return await this.authService.refresh(req, res);
    }

    @Post("register")
    async register(
        @Res({ passthrough: true }) res: Response,
        @Body() dto: RegisterDto,
    ) {
        return await this.authService.register(res, dto);
    }

    @Post("login")
    async login(
        @Res({ passthrough: true }) res: Response,
        @Body() dto: LoginDto,
    ) {
        return await this.authService.login(res, dto);
    }

    @Post("logout")
    async logout(@Res({ passthrough: true }) res: Response, @Req() req: Request) {
        return this.authService.logout(res, req);
    }
}
