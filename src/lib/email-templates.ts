import { escapeHrefAttr, escapeHtmlAttr } from "./escape";

export function generateVerificationEmailTemplate(verifyUrl: string) {
  return {
    subject: 'Verify your email',
    html: `
      <!DOCTYPE html>
      <html>
        <head>
          <meta charset="UTF-8">
          <meta name="viewport" content="width=device-width, initial-scale=1.0">
          <title>Verify your email</title>
        </head>
        <body style="font-family: Arial, sans-serif; line-height: 1.6; color: #333;">
          <div style="max-width: 600px; margin: 0 auto; padding: 20px;">
            <h2 style="color: #2563eb;">Welcome to SkillPassport</h2>
            <p>Thank you for signing up! Please verify your email address by clicking the button below:</p>
            <div style="text-align: center; margin: 30px 0;">
              <a href="${escapeHrefAttr(verifyUrl)}" style="background-color: #2563eb; color: white; padding: 12px 24px; text-decoration: none; border-radius: 4px; display: inline-block;">Verify Email</a>
            </div>
            <p>Or copy and paste this link into your browser:</p>
            <p style="word-break: break-all; color: #666;">${verifyUrl}</p>
            <p style="margin-top: 30px; font-size: 14px; color: #666;">This link will expire in 24 hours.</p>
          </div>
        </body>
      </html>
    `,
    text: `Welcome to SkillPassport!

Please verify your email address by visiting:
${verifyUrl}

This link will expire in 24 hours.`,
  };
}

export function generatePasswordResetEmailTemplate(resetUrl: string) {
  return {
    subject: 'Reset your password',
    html: `
      <!DOCTYPE html>
      <html>
        <head>
          <meta charset="UTF-8">
          <meta name="viewport" content="width=device-width, initial-scale=1.0">
          <title>Reset your password</title>
        </head>
        <body style="font-family: Arial, sans-serif; line-height: 1.6; color: #333;">
          <div style="max-width: 600px; margin: 0 auto; padding: 20px;">
            <h2 style="color: #2563eb;">Reset your password</h2>
            <p>We received a request to reset your password. Click the button below to reset it:</p>
            <div style="text-align: center; margin: 30px 0;">
              <a href="${escapeHrefAttr(resetUrl)}" style="background-color: #2563eb; color: white; padding: 12px 24px; text-decoration: none; border-radius: 4px; display: inline-block;">Reset Password</a>
            </div>
            <p>Or copy and paste this link into your browser:</p>
            <p style="word-break: break-all; color: #666;">${resetUrl}</p>
            <p style="margin-top: 30px; font-size: 14px; color: #666;">This link will expire in 1 hour.</p>
            <p style="font-size: 14px; color: #666;">If you didn't request this password reset, please ignore this email.</p>
          </div>
        </body>
      </html>
    `,
    text: `Reset your password

We received a request to reset your password. Visit the link below to reset it:
${resetUrl}

This link will expire in 1 hour.

If you didn't request this password reset, please ignore this email.`
  };
}

/**
 * Build learner invitation email template for bulk imports
 * Provides temporary password for immediate login
 * 
 * @param name - Learner's full name
 * @param email - Learner's email address
 * @param temp_password - Temporary password for first login
 * @param loginUrl - Full login URL (e.g., https://skillpassport.rareminds.in/login)
 * @returns Email template with subject, html and text
 */
export function buildLearnerInvitationEmail(
  name: string,
  email: string,
  temp_password: string,
  loginUrl: string
): { subject: string; html: string; text: string } {
  return {
    subject: 'Welcome to SkillPassport - Your Account is Ready!',
    html: `
      <!DOCTYPE html>
      <html>
        <head>
          <meta charset="UTF-8">
          <meta name="viewport" content="width=device-width, initial-scale=1.0">
          <title>Welcome to SkillPassport</title>
        </head>
        <body style="font-family: Arial, sans-serif; line-height: 1.6; color: #333;">
    <div style="max-width: 600px; margin: 0 auto;">
      <h2>Welcome to SkillPassport!</h2>
      <p>Hi ${escapeHtmlAttr(name)},</p>
      <p>Your learner account has been created by your institution.</p>
      
      <div style="background-color: #f5f5f5; padding: 20px; border-radius: 5px; margin: 20px 0;">
        <h3 style="margin-top: 0;">Login Details:</h3>
        <p><strong>Portal:</strong> <a href="${escapeHrefAttr(loginUrl)}">${loginUrl}</a></p>
        <p><strong>Email:</strong> ${escapeHtmlAttr(email)}</p>
        <p><strong>Temporary Password:</strong> <code style="background: #fff; padding: 4px 8px; border-radius: 3px; font-family: monospace; font-size: 14px;">${escapeHtmlAttr(temp_password)}</code></p>
      </div>
      
      <p style="font-size: 14px; color: #666;"><strong>Important:</strong> Please change your temporary password after first login.</p>
      
      <p>Best regards,<br>SkillPassport Team</p>
    </div>
        </body>
      </html>
  `,
    text: `Welcome to SkillPassport!

Hi ${name},

Your learner account has been created by your institution.

Login Details:
Portal: ${loginUrl}
Email: ${email}
Temporary Password: ${temp_password}

Important: Please change your temporary password after first login.

Best regards,
SkillPassport Team`,
  };
}

/**
 * Invitation for a candidate who applied through Zoho Recruit. It is the only
 * email they receive: credentials plus a button to the login page.
 */
export function buildCandidateInvitationEmail(
  name: string,
  email: string,
  temp_password: string,
  loginUrl: string
): { subject: string; html: string; text: string } {
  return {
    subject: 'Welcome to SkillPassport - Your Account is Ready!',
    html: `
      <!DOCTYPE html>
      <html>
        <head>
          <meta charset="UTF-8">
          <meta name="viewport" content="width=device-width, initial-scale=1.0">
          <title>Welcome to SkillPassport</title>
        </head>
        <body style="font-family: Arial, sans-serif; line-height: 1.6; color: #333;">
    <div style="max-width: 600px; margin: 0 auto;">
      <h2>Welcome to SkillPassport!</h2>
      <p>Hi ${escapeHtmlAttr(name)},</p>
      <p>Your SkillPassport account has been created because you applied for a job.</p>

      <div style="background-color: #f5f5f5; padding: 20px; border-radius: 5px; margin: 20px 0;">
        <p><strong>Email:</strong> ${escapeHtmlAttr(email)}</p>
        <p><strong>Temporary Password:</strong> <code style="background: #fff; padding: 4px 8px; border-radius: 3px; font-family: monospace; font-size: 14px;">${escapeHtmlAttr(temp_password)}</code></p>
      </div>

      <div style="text-align: center; margin: 30px 0;">
        <a href="${escapeHrefAttr(loginUrl)}" style="background-color: #2563eb; color: white; padding: 12px 24px; text-decoration: none; border-radius: 4px; display: inline-block; font-weight: bold;">LOGIN NOW</a>
      </div>

      <p style="font-size: 14px; color: #666;"><strong>Important:</strong> Please change your temporary password after your first login.</p>

      <p>Best regards,<br>SkillPassport Team</p>
    </div>
        </body>
      </html>
  `,
    text: `Welcome to SkillPassport!

Hi ${name},

Your SkillPassport account has been created because you applied for a job.

Email: ${email}
Temporary Password: ${temp_password}

Login now: ${loginUrl}

Please change your temporary password after your first login.

Best regards,
SkillPassport Team`,
  };
}

export function buildFacultyInvitationEmail(
  name: string,
  email: string,
  temp_password: string,
  loginUrl: string
): { subject: string; html: string; text: string } {
  return {
    subject: 'Welcome to SkillPassport - Your Faculty Account is Ready!',
    html: `
      <!DOCTYPE html>
      <html>
        <head>
          <meta charset="UTF-8">
          <meta name="viewport" content="width=device-width, initial-scale=1.0">
          <title>Welcome to SkillPassport</title>
        </head>
        <body style="font-family: Arial, sans-serif; line-height: 1.6; color: #333;">
    <div style="max-width: 600px; margin: 0 auto;">
      <h2>Welcome to SkillPassport!</h2>
      <p>Hi ${escapeHtmlAttr(name)},</p>
      <p>Your faculty account has been created by your institution.</p>

      <div style="background-color: #f5f5f5; padding: 20px; border-radius: 5px; margin: 20px 0;">
        <h3 style="margin-top: 0;">Login Details:</h3>
        <p><strong>Portal:</strong> <a href="${escapeHrefAttr(loginUrl)}">${loginUrl}</a></p>
        <p><strong>Email:</strong> ${escapeHtmlAttr(email)}</p>
        <p><strong>Temporary Password:</strong> <code style="background: #fff; padding: 4px 8px; border-radius: 3px; font-family: monospace; font-size: 14px;">${escapeHtmlAttr(temp_password)}</code></p>
      </div>

      <p style="font-size: 14px; color: #666;"><strong>Important:</strong> Please change your temporary password after first login.</p>

      <p>Best regards,<br>SkillPassport Team</p>
    </div>
        </body>
      </html>
  `,
    text: `Welcome to SkillPassport!

Hi ${name},

Your faculty account has been created by your institution.

Login Details:
Portal: ${loginUrl}
Email: ${email}
Temporary Password: ${temp_password}

Important: Please change your temporary password after first login.

Best regards,
SkillPassport Team`,
  };
}

/** Invitation for a school teacher created by the bulk CSV teacher import. */
export function buildTeacherInvitationEmail(
  name: string,
  email: string,
  temp_password: string,
  loginUrl: string
): { subject: string; html: string; text: string } {
  return {
    subject: 'Welcome to SkillPassport - Your Teacher Account is Ready!',
    html: `
      <!DOCTYPE html>
      <html>
        <head>
          <meta charset="UTF-8">
          <meta name="viewport" content="width=device-width, initial-scale=1.0">
          <title>Welcome to SkillPassport</title>
        </head>
        <body style="font-family: Arial, sans-serif; line-height: 1.6; color: #333;">
    <div style="max-width: 600px; margin: 0 auto;">
      <h2>Welcome to SkillPassport!</h2>
      <p>Hi ${escapeHtmlAttr(name)},</p>
      <p>Your teacher account has been created by your school.</p>

      <div style="background-color: #f5f5f5; padding: 20px; border-radius: 5px; margin: 20px 0;">
        <h3 style="margin-top: 0;">Login Details:</h3>
        <p><strong>Portal:</strong> <a href="${escapeHrefAttr(loginUrl)}">${escapeHtmlAttr(loginUrl)}</a></p>
        <p><strong>Email:</strong> ${escapeHtmlAttr(email)}</p>
        <p><strong>Temporary Password:</strong> <code style="background: #fff; padding: 4px 8px; border-radius: 3px; font-family: monospace; font-size: 14px;">${escapeHtmlAttr(temp_password)}</code></p>
      </div>

      <p style="font-size: 14px; color: #666;"><strong>Important:</strong> Please change your temporary password after first login.</p>

      <p>Best regards,<br>SkillPassport Team</p>
    </div>
        </body>
      </html>
  `,
    text: `Welcome to SkillPassport!

Hi ${name},

Your teacher account has been created by your school.

Login Details:
Portal: ${loginUrl}
Email: ${email}
Temporary Password: ${temp_password}

Important: Please change your temporary password after first login.

Best regards,
SkillPassport Team`,
  };
}
