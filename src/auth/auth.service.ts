import { ConflictException, Injectable } from "@nestjs/common";
import { RegisterDto } from "./dto/register.dto";
import { PrismaService } from "../prisma/prisma.service";
import { ConfigService } from "@nestjs/config";
import { hashPassword } from "../utils/hashPassword";
import { JwtPayload, JwtTokens } from "../interfaces/jwt.interface";
import { JwtService } from "@nestjs/jwt";
import { StringValue } from "ms";

@Injectable()
export class AuthService {
    private readonly JWT_ACCESS_TOKEN_TTL: string | number;
    private readonly JWT_REFRESH_TOKEN_TTL: string | number;

    constructor(
        private readonly prismaService: PrismaService,
        private readonly configureService: ConfigService,
        private readonly jwtService: JwtService,
    ) {
        this.JWT_REFRESH_TOKEN_TTL = this.configureService.getOrThrow(
            "JWT_REFRESH_EXPIRES",
        );
        this.JWT_ACCESS_TOKEN_TTL =
            this.configureService.getOrThrow("JWT_ACCESS_EXPIRES");
    }
    async register(user: RegisterDto) {
        const { email, password, name } = user;

        const existUser = await this.prismaService.user.findUnique({
            where: {
                email,
            },
        });

        if (existUser) {
            throw new ConflictException("User already exists");
        }

        const hashedPassword: string = await hashPassword(password, 10);

        const cUser = await this.prismaService.user.create({
            data: {
                email: email,
                password: hashedPassword,
                name: name,
                role: "USER",
            },
        });

        const { refreshToken, accessToken } = this.generateTokens(cUser.id);

        await this.prismaService.user.update({
            where: {
                id: cUser.id,
            },
            data: {
                refreshToken,
            },
        });

        return { accessToken };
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
}
