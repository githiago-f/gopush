import nacl from "https://esm.sh/tweetnacl@1.0.3";

const encode64 = bytes => btoa(String.fromCharCode(...bytes));
const encode64url = bytes => encode64(bytes).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
const topicID = `flow-${crypto.randomUUID()}`;
const owner = nacl.sign.keyPair();
const joiningDevice = nacl.sign.keyPair();
const ownerPublic = encode64(owner.publicKey);
const bodyText = value => JSON.stringify(value);

function signedHeaders(method, path, body, keyPair, deviceID) {
  const timestamp = String(Math.floor(Date.now() / 1000));
  const nonce = encode64url(crypto.getRandomValues(new Uint8Array(18)));
  const canonical = [method, path, timestamp, nonce, body].join("\n");
  const signature = encode64(nacl.sign.detached(new TextEncoder().encode(canonical), keyPair.secretKey));
  return {
    "X-Signature": signature,
    "X-Signature-Timestamp": timestamp,
    "X-Signature-Nonce": nonce,
    ...(deviceID ? { "X-Device-ID": deviceID } : {}),
  };
}

const createBody = { id: topicID, owner_public_key: ownerPublic };
const created = lazyapi.send("createTopic", {
  body: createBody,
  headers: signedHeaders("POST", "/api/topics", bodyText(createBody), owner),
});
test("create a topic and its first device", () => {
  expect(created).toHaveStatus(201);
  expect(created.json()).toHaveProperty("id", topicID);
  expect(created.json().device_id).toBeTruthy();
});
const ownerDeviceID = created.json().device_id;

const invite = lazyapi.send("createInvite", {
  params: { topicId: topicID },
  headers: signedHeaders("POST", `/api/topics/${topicID}/invites`, "", owner, ownerDeviceID),
});
test("create a one-time topic invite", () => {
  expect(invite).toHaveStatus(201);
  expect(invite.json().access_code).toBeTruthy();
});
const joined = lazyapi.send("acceptInvite", {
  params: { topicId: topicID },
  body: { access_code: invite.json().access_code, public_key: encode64(joiningDevice.publicKey) },
});
test("join the topic with the invite", () => {
  expect(joined).toHaveStatus(201);
  expect(joined.json().topic_id).toBe(topicID);
  expect(joined.json().id).not.toBe(ownerDeviceID);
});
const reusedInvite = lazyapi.send("acceptInvite", {
  params: { topicId: topicID },
  body: { access_code: invite.json().access_code, public_key: encode64(nacl.sign.keyPair().publicKey) },
});
test("invite cannot be accepted a second time", () => expect(reusedInvite).toHaveStatus(403));

const firstCiphertext = encode64url(new TextEncoder().encode("opaque-notification-one"));
const firstBody = { ciphertext: firstCiphertext };
const publishedOne = lazyapi.send("publishNotification", {
  params: { topicId: topicID },
  body: firstBody,
  headers: signedHeaders("POST", `/api/topics/${topicID}/notifications`, bodyText(firstBody), owner, ownerDeviceID),
});
test("publish to the topic", () => {
  expect(publishedOne).toHaveStatus(202);
  expect(publishedOne.json()).toHaveProperty("topic_id", topicID);
});

const firstRead = lazyapi.send("readTopicEvents", {
  params: { topicId: topicID },
  query: { once: "true" },
  headers: signedHeaders("GET", `/api/topics/${topicID}/events`, "", joiningDevice, joined.json().id),
});
test("new device reads the pending topic event over SSE", () => {
  expect(firstRead).toHaveStatus(200);
  expect(firstRead.header("content-type")).toMatch("text/event-stream");
  expect(firstRead.text()).toContain(firstCiphertext);
});
const firstSequence = Number(firstRead.text().match(/id: (\d+)/)?.[1]);
test("SSE assigns a resumable topic sequence", () => expect(firstSequence).toBeGreaterThan(0));

const secondCiphertext = encode64url(new TextEncoder().encode("opaque-notification-two"));
const secondBody = { ciphertext: secondCiphertext };
const publishedTwo = lazyapi.send("publishNotification", {
  params: { topicId: topicID },
  body: secondBody,
  headers: signedHeaders("POST", `/api/topics/${topicID}/notifications`, bodyText(secondBody), owner, ownerDeviceID),
});
test("publish the next notification to the same topic", () => expect(publishedTwo).toHaveStatus(202));

const resumed = lazyapi.send("readTopicEvents", {
  params: { topicId: topicID },
  query: { once: "true" },
  headers: {
    ...signedHeaders("GET", `/api/topics/${topicID}/events`, "", joiningDevice, joined.json().id),
    "Last-Event-ID": String(firstSequence),
  },
});
test("reconnect reads only notifications after Last-Event-ID", () => {
  expect(resumed).toHaveStatus(200);
  expect(resumed.text()).toContain(secondCiphertext);
  expect(resumed.text()).not.toContain(firstCiphertext);
});
