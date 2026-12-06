
import crypto from "crypto";

export const config = {
  api: { bodyParser: false },
};

async function getRawBody(req) {
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  return Buffer.concat(chunks);
}

function sha256(value) {
  return crypto
    .createHash("sha256")
    .update(String(value).trim().toLowerCase())
    .digest("hex");
}

export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).send("Method not allowed");
  }

  try {
    const rawBody = await getRawBody(req);
    const signature = req.headers["x-razorpay-signature"];
    const secret = process.env.RAZORPAY_WEBHOOK_SECRET;

    if (!secret || !signature) {
      return res.status(400).send("Missing webhook configuration");
    }

    const expected = crypto
      .createHmac("sha256", secret)
      .update(rawBody)
      .digest("hex");

    const a = Buffer.from(expected, "hex");
    const b = Buffer.from(signature, "hex");

    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      return res.status(400).send("Invalid signature");
    }

    const payload = JSON.parse(rawBody.toString("utf8"));

    if (payload.event !== "payment.captured") {
      return res.status(200).send("Event ignored");
    }

    const payment = payload.payload?.payment?.entity;
    if (!payment || payment.status !== "captured") {
      return res.status(200).send("Payment not captured");
    }

    const user_data = {};

    if (payment.email) user_data.em = [sha256(payment.email)];
    if (payment.contact) {
      const phone = String(payment.contact).replace(/\D/g, "");
      if (phone) user_data.ph = [sha256(phone)];
    }

    const event = {
      data: [{
        event_name: "Purchase",
        event_time: Math.floor(Date.now() / 1000),
        event_id: payment.id,
        action_source: "website",
        event_source_url: "https://samvedana.in/",
        user_data,
        custom_data: {
          currency: payment.currency || "INR",
          value: payment.amount / 100
        }
      }]
    };

    if (process.env.META_TEST_EVENT_CODE) {
      event.test_event_code = process.env.META_TEST_EVENT_CODE;
    }

    const version = process.env.META_API_VERSION || "v23.0";
    const url = `https://graph.facebook.com/${version}/${process.env.META_PIXEL_ID}/events?access_token=${process.env.META_ACCESS_TOKEN}`;

    const response = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(event)
    });

    const result = await response.json();

    if (!response.ok) {
      console.error("Meta API error:", result);
      return res.status(500).send("Meta event failed");
    }

    return res.status(200).send("Purchase event sent");
  } catch (error) {
    console.error("Webhook error:", error);
    return res.status(500).send("Webhook processing failed");
  }
}
