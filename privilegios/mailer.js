const nodemailer = require("nodemailer");
require("dotenv").config();

const transporter = nodemailer.createTransport({
  pool: true,
  maxConnections: 1,
  maxMessages: 50,
  rateDelta: 10000,
  rateLimit: 1,
  host: "smtp.gmail.com",
  port: 465,
  secure: true,
  auth: {
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASS,
  },
});

function envolverPlantillaHTML(contenidoCuerpo) {
  return `<!DOCTYPE html><html><head><meta charset="utf-8"></head>
    <body style="font-family: Helvetica, Arial, sans-serif; background-color: #f4f6f9; margin: 0; padding: 20px; color: #333;">
      <table width="100%" border="0" cellspacing="0" cellpadding="0" style="max-width: 600px; margin: 0 auto; background-color: #ffffff; border-radius: 8px; overflow: hidden; box-shadow: 0 2px 8px rgba(0,0,0,0.1);">
        <tr><td style="background-color: #0d6efd; padding: 22px; text-align: center; color: #ffffff;">
          <h3 style="margin: 0; font-size: 18px; font-weight: bold; text-transform: uppercase;">Hospital Universitario "Dr. José Eleuterio González"</h3>
          <p style="margin: 6px 0 0 0; font-size: 12px; opacity: 0.9;">Universidad Autónoma de Nuevo León · Jefatura de Recursos Humanos</p>
        </td></tr>
        <tr><td style="padding: 25px; line-height: 1.6; font-size: 13px;">
          ${contenidoCuerpo}
        </td></tr>
        <tr><td style="background-color: #f8f9fa; padding: 15px; text-align: center; font-size: 11px; color: #6c757d; border-top: 1px solid #eeeeee;">
          <p style="margin: 0;"><strong>Coordinación de Calidad - Jefatura de Recursos Humanos</strong></p>
          <p style="margin: 3px 0 0 0;">Contacto oficial: <a href="mailto:calidad.rh.hu@gmail.com" style="color: #0d6efd; text-decoration: none;">calidad.rh.hu@gmail.com</a></p>
          <p style="margin: 8px 0 0 0; font-size: 10px; color: #8c959f;">Hospital Universitario "Dr. José Eleuterio González" · Control de Credenciales y Privilegios Médicos</p>
        </td></tr>
      </table>
    </body></html>`;
}

function htmlATextoPlano(html) {
  return String(html || "")
    .replace(/<style[\s\S]*?<\/style>/gi, "")
    .replace(/<script[\s\S]*?<\/script>/gi, "")
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<\/(p|div|h[1-6]|tr|li)>/gi, "\n")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/[ \t]+\n/g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .replace(/[ \t]{2,}/g, " ")
    .trim();
}

async function enviarCorreoInstitucional(para, asunto, cuerpoHtml, opciones = {}) {
  if (!para || !String(para).includes("@")) {
    throw new Error("Dirección de correo destino no válida: " + para);
  }
  const usarPlantilla = opciones.envolverPlantilla !== false;
  const htmlFinal = usarPlantilla ? envolverPlantillaHTML(cuerpoHtml) : cuerpoHtml;
  const textoFinal = opciones.texto || htmlATextoPlano(htmlFinal);
  const remitenteCorreo = String(process.env.SMTP_USER || "").trim();
  const replyToCorreo = String(opciones.replyTo || process.env.SMTP_REPLY_TO || remitenteCorreo).trim();
  const nombreRemitente = process.env.SMTP_FROM_NAME || "Coordinación de Calidad - Hospital Universitario";

  try {
    const info = await transporter.sendMail({
      from: `"${nombreRemitente}" <${remitenteCorreo}>`,
      replyTo: replyToCorreo,
      to: String(para).trim(),
      subject: String(asunto || "").trim(),
      text: textoFinal,
      html: htmlFinal,
      attachments: opciones.adjuntos || [],
    });
    return { exito: true, messageId: info.messageId };
  } catch (err) {
    const msgErr = String(err && err.message ? err.message : err);
    if (/550[- ]5.4.5|Daily user sending limit exceeded|421[- ]4.7.0/i.test(msgErr)) {
      throw new Error("Google detuvo temporalmente los envíos de " + remitenteCorreo + " por cuota diaria (550 5.4.5). El límite se restablece automáticamente en un máximo de 24 horas.");
    }
    throw err;
  }
}

module.exports = { enviarCorreoInstitucional, envolverPlantillaHTML, htmlATextoPlano };
