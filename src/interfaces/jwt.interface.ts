export interface JwtPayload {
    id: string;
}

export interface JwtTokens {
    accessToken: string;
    refreshToken: string;
}
