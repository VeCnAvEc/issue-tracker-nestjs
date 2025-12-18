import * as bcrypt from "bcrypt";

export async function hashPassword(
    password: string,
    saltRound: number = 10,
): Promise<string> {
    return await bcrypt.hash(password, saltRound);
}
