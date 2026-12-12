// Only the API calls used to set up and verify the real browser fixtures.
import { api } from "./loopback";

type Named = { id: string; name: string };
type Message = { id: string; content: string };
type Conversation = { id: string; kind: string; participants: { displayName: string }[] };

export class KachdClient {
  constructor(readonly token?: string) {}

  private async request<T>(path: string, body?: object): Promise<T> {
    const response = await fetch(api + path, {
      method: body ? "POST" : "GET",
      redirect: "error",
      headers: {
        "Content-Type": "application/json",
        ...(this.token ? { Authorization: `Bearer ${this.token}` } : {}),
      },
      body: body ? JSON.stringify(body) : undefined,
    });
    if (!response.ok) throw Object.assign(new Error(`Fixture HTTP ${response.status}`), { status: response.status });
    const result = await response.json();
    if (result.ok !== true || result.data == null) throw new Error("Invalid fixture response");
    return result.data;
  }

  private async list<T>(path: string): Promise<T[]> {
    const data = await this.request<T[] | { items: T[] }>("/api/v1" + path);
    const items = Array.isArray(data) ? data : data.items;
    if (!Array.isArray(items)) throw new Error("Expected an API list");
    return items;
  }

  register(body: { username: string; displayName: string; email: string; password: string }) {
    return this.request<{ token: string; user: { id: string } }>("/api/v1/auth/register", body);
  }
  createCommunity(body: { name: string; visibility: "private" }) {
    return this.request<Named>("/api/v1/communities", body);
  }
  communities() { return this.list<Named>("/communities"); }
  createChannel(id: string, body: { name: string; kind: string }) {
    return this.request<Named>(`/api/v1/communities/${id}/channels`, body);
  }
  channels(id: string) { return this.list<Named>(`/communities/${id}/channels`); }
  sendMessage(id: string, content: string) {
    return this.request<Message>(`/api/v1/channels/${id}/messages`, { content });
  }
  async messages(id: string) { return (await this.list<Message>(`/channels/${id}/messages`)).reverse(); }
  createDm(peerUserId: string) { return this.request<Conversation>("/api/v1/conversations", { peerUserId }); }
  conversations() { return this.list<Conversation>("/conversations"); }
  async dmMessages(id: string) { return (await this.list<Message>(`/conversations/${id}/messages`)).reverse(); }
  discover() { return this.request<{ features: { livekitConfigured: boolean } }>("/.well-known/kachd-instance"); }
  voiceParticipants(id: string) { return this.list<unknown>(`/voice/${id}/participants`); }
  voiceToken(targetId: string) {
    return this.request<{ url: string; token: string }>("/api/v1/livekit/token", { roomKind: "channel", targetId });
  }
}
