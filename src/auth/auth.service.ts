import {
    ConflictException,
    Injectable,
    NotFoundException,
    UnauthorizedException,
} from "@nestjs/common";
import { RegisterDto } from "./dto/register.dto";
import { PrismaService } from "../prisma/prisma.service";
import { ConfigService } from "@nestjs/config";
import { comparePasswords, hash } from '../utils/hash';
import { JwtPayload, JwtTokens } from "../interfaces/jwt.interface";
import { JwtService } from "@nestjs/jwt";
import { StringValue } from "ms";
import type { Request, Response } from "express";
import { isDev } from "../utils/is-dev";
import { LoginDto } from "./dto/login.dto";
import * as bcrypt from "bcrypt";

@Injectable()
export class AuthService {
    private readonly JWT_ACCESS_TOKEN_TTL: string | number;
    private readonly JWT_REFRESH_TOKEN_TTL: string | number;

    private readonly COOKIE_DOMAIN: string;

    constructor(
        private readonly prismaService: PrismaService,
        private readonly configService: ConfigService,
        private readonly jwtService: JwtService,
    ) {
        this.JWT_REFRESH_TOKEN_TTL = this.configService.getOrThrow(
            "JWT_REFRESH_EXPIRES",
        );
        this.JWT_ACCESS_TOKEN_TTL =
            this.configService.getOrThrow("JWT_ACCESS_EXPIRES");
        this.COOKIE_DOMAIN = this.configService.getOrThrow("COOKIE_DOMAIN");
    }

    async register(res: Response, user: RegisterDto) {
        const { email, password, name } = user;

        const existUser = await this.prismaService.user.findUnique({
            where: {
                email,
            },
        });

        if (existUser) {
            throw new ConflictException("User already exists");
        }

        const hashedPassword: string = await hash(password, 10);

        const cUser = await this.prismaService.user.create({
            data: {
                email: email,
                password: hashedPassword,
                name: name,
                role: "USER",
            },
        });

        const jwtTokens = this.generateTokens(cUser.id);

        await this.prismaService.user.update({
            where: {
                id: cUser.id,
            },
            data: {
                refreshToken: await hash(jwtTokens.refreshToken, 10),
            },
        });

        return this.auth(res, cUser.id);
    }

    async login(res: Response, dto: LoginDto) {
        const { email, password } = dto;

        const user = await this.prismaService.user.findUnique({
            where: {
                email,
            },
        });

        if (!user) {
            throw new NotFoundException("Invalid password or login");
        }

        const isValidPassword = await comparePasswords(password, user.password);

        if (!isValidPassword) {
            throw new NotFoundException("Invalid password or login");
        }

        return this.auth(res, user.id);
    }

    async refresh(req: Request, res: Response) {
        const refreshToken: string = req.cookies["refreshToken"];

        if (!refreshToken) {
            throw new UnauthorizedException("Refresh token not found");
        }
        const payload: JwtPayload = await this.jwtService.verify(refreshToken);

        if (payload) {
            const user = await this.prismaService.user.findUnique({
                where: {
                    id: payload.id,
                },
                select: {
                    id: true,
                },
            });

            if (!user) {
                throw new NotFoundException("User not found");
            }

            return this.auth(res, user.id);
        }
    }

    private generateTokens(id: string): JwtTokens {
        const payload: JwtPayload = {
            id,
        };

        const accessToken = this.jwtService.sign(payload, {
            expiresIn: this.JWT_ACCESS_TOKEN_TTL as StringValue,
        });

        const refreshToken = this.jwtService.sign(payload, {
            expiresIn: this.JWT_REFRESH_TOKEN_TTL as StringValue,
        });

        return {
            accessToken,
            refreshToken,
        };
    }

    async logout(res: Response, req: Request) {
        const refreshToken: string = String(req.cookies["refreshToken"]);

        if (!refreshToken) {
            throw new UnauthorizedException("Refresh token not found");
        }

        let payload: JwtPayload;

        try {
            payload = await this.jwtService.verifyAsync(refreshToken);
        } catch {
            throw new UnauthorizedException("Invalid refresh token");
        }

        await this.prismaService.user.update({
            where: {
                id: payload.id,
            },
            data: {
                refreshToken,
            },
        });

        this.setCookie(res, "refreshToken", new Date(0));

        return true;
    }

    private auth(res: Response, id: string) {
        const { accessToken, refreshToken } = this.generateTokens(id);

        this.setCookie(
            res,
            refreshToken,
            new Date(Date.now() + 1000 * 60 * 60 * 24 * 7),
        );

        return { accessToken };
    }

    private setCookie(res: Response, value: string, expires: Date) {
        res.cookie("refreshToken", value, {
            httpOnly: true,
            domain: this.COOKIE_DOMAIN,
            expires,
            secure: !isDev(this.configService),
            sameSite: isDev(this.configService) ? "none" : "lax",
        });
    }
}
