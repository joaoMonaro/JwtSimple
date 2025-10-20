import Fastify, { type FastifyRequest, type FastifyReply } from 'fastify';
import bcrypt from "bcrypt";
import jwt from 'jsonwebtoken';

const app = Fastify({ logger: true });

const JWT_SECRET = 'segredo';

interface JwtUser {
    id: number;
    email: string;
    iat: number;
    exp: number; 
}

declare module "fastify" {
    export interface FastifyRequest {
        user?: JwtUser;
    }
}

async function authenticate(request: FastifyRequest, reply: FastifyReply) {
    try {
        const token = request.headers.authorization?.replace("Bearer", "");

        if (!token) {
            throw new Error("Token não informado");
        }

        const decodedJwt = jwt.verify(token, JWT_SECRET) as JwtUser;
        request.user = decodedJwt;
    } catch (err) {
        reply.status(401).send({ message: err instanceof Error ? err.message : String(err) });
    }
}

interface User {
    id: number;
    name: string;
    email: string;
    password: string;
}

const users: User[] = [];

app.get('/', async () => {
    return { users };
});

app.post('/register', async (request, reply) => {
    const {name, email, password} = request.body as any;

    const user = users.find(u => u.email === email);

    if (user) {
        return reply.status(409).send({ message: 'Email ja cadastrado!' });
    }

    const hashedPassword = await bcrypt.hash(password, 10);

    const newUser = { id: users.length + 1, name, email, password: hashedPassword};

    users.push(newUser);

    return reply.status(201).send({ message: 'Usuario criado com sucesso'});
});

app.post('/login', async (request, reply) => {
    const { email, password } = request.body as any;

    const user = users.find((u) => u.email = email);

    if (!user) {
        return reply.status(401).send({ message: 'Credenciais não são válidas' });
    }

    const isCorrectPassword = await bcrypt.compare(password, user.password);

    if (!isCorrectPassword) {
        return reply.status(401).send({ message: 'Credenciais não são válidas' });
    }

    const token = jwt.sign({ id: user.id, email: user.email }, JWT_SECRET, { expiresIn: '1h' });

    return { token };
});

app.get('/me', { onRequest: [authenticate] }, async(request, reply) => {
    return request.user;
});

const start = async () => {
    try {
        await app.listen({ port: 3333 });
    } catch (err) {
        app.log.error(err);
        // process.exit(1);
    }
}

start();