import { test, expect } from "@playwright/test";
import { generate } from "otplib";
test("isolated browser enrollment, password challenge, recovery and invitation", async ({
  page,
  request,
  baseURL,
}) => {
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  const password = "browser fixture password 1234";
  await page.goto("/");
  await page
    .getByLabel("Token de instalação")
    .fill("browser-fixture-install-token");
  await page.getByLabel("Seu nome").fill("Fixture Admin");
  await page.getByLabel("Usuário", { exact: true }).fill("admin");
  await page.getByLabel("Senha", { exact: true }).fill(password);
  await page.getByRole("button", { name: "Criar conta" }).click();
  await expect(
    page.getByRole("heading", { name: "Ranking", exact: true }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Segurança", exact: true }).click();
  await expect(page.getByText(/MFA desativado/)).toBeVisible();
  await expect(
    page.getByLabel("Código do autenticador", { exact: true }),
  ).toHaveCount(0);
  await page.getByLabel("Senha para ativar MFA").fill(password);
  await page.getByRole("button", { name: "Ativar MFA", exact: true }).click();
  await page
    .getByRole("button", { name: "Cancelar ativação", exact: true })
    .click();
  await expect(page.getByText(/MFA desativado/)).toBeVisible();
  await page.getByLabel("Senha para ativar MFA").fill(password);
  await page.getByRole("button", { name: "Ativar MFA", exact: true }).click();
  const secret = await page.locator("code").innerText();
  await page.getByLabel("Código de ativação").fill(await generate({ secret }));
  await page
    .getByRole("button", { name: "Confirmar ativação", exact: true })
    .click();
  await expect(
    page.getByRole("status").filter({ hasText: "MFA ativado" }),
  ).toBeVisible();
  const recovery = (await page.locator("pre").innerText()).split("\n");
  expect(recovery).toHaveLength(10);
  await page
    .getByRole("button", { name: "Fechar janela", exact: true })
    .click();
  await expect(
    page.getByRole("heading", { name: "Ranking", exact: true }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Segurança", exact: true }).click();
  await page
    .getByLabel("Senha atual", { exact: true })
    .fill("wrong fixture password");
  await page
    .getByLabel("Código do autenticador", { exact: true })
    .fill("123456");
  await page.getByRole("button", { name: "Reautenticar", exact: true }).click();
  await expect(
    page.getByText("Credenciais ou solicitação inválidas.", { exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("heading", { name: "Segurança da conta", exact: true }),
  ).toBeVisible();
  expect((await page.request.get("/api/clients")).status()).toBe(200);
  await page.getByRole("button", { name: "Consultar sessões da rede" }).click();
  await expect(
    page.getByRole("columnheader", { name: "Última interação" }),
  ).toBeVisible();
  await page
    .getByRole("button", { name: "Fechar janela", exact: true })
    .click();
  if (
    await page
      .getByRole("button", { name: "Abrir menu", exact: true })
      .isVisible()
  )
    await page.getByRole("button", { name: "Abrir menu", exact: true }).click();
  await page.getByRole("link", { name: "Usuários", exact: true }).click();
  await page
    .getByRole("button", { name: "Criar usuário", exact: true })
    .click();
  await page.getByLabel("Nome", { exact: true }).fill("Fixture Reader");
  await page.getByLabel("Usuário", { exact: true }).fill("reader");
  await page
    .getByRole("button", { name: "Criar usuário", exact: true })
    .last()
    .click();
  await expect(page.getByText(/Entregue este convite/)).toBeVisible();
  expect(await page.locator("code").innerText()).toHaveLength(43);
  await page.getByRole("button", { name: "Concluir", exact: true }).click();
  if (
    await page
      .getByRole("button", { name: "Abrir menu", exact: true })
      .isVisible()
  )
    await page.getByRole("button", { name: "Abrir menu", exact: true }).click();
  await page.getByRole("button", { name: "Sair do painel" }).click();
  await page.getByLabel("Usuário", { exact: true }).fill("admin");
  await page.getByLabel("Senha", { exact: true }).fill(password);
  await page.getByRole("button", { name: "Entrar", exact: true }).click();
  await expect(page.getByLabel("Código do autenticador")).toBeVisible();
  expect((await page.request.get("/api/clients")).status()).toBe(401);
  await page.getByRole("button", { name: "Cancelar", exact: true }).click();
  await page.getByRole("button", { name: "Perdi meu autenticador" }).click();
  await page.getByLabel("Usuário", { exact: true }).fill("admin");
  await page.getByLabel("Senha", { exact: true }).fill(password);
  await page.getByLabel("Código de recuperação").fill(recovery[0]);
  await page.getByRole("button", { name: "Entrar", exact: true }).click();
  await expect(page.locator("code")).toBeVisible();
  expect(await page.locator("code").innerText()).not.toBe(secret);
  const replacementSecret = await page.locator("code").innerText();
  await page
    .getByLabel("Código do autenticador")
    .fill(await generate({ secret: replacementSecret }));
  await page.getByRole("button", { name: "Entrar", exact: true }).click();
  await page
    .getByRole("button", { name: "Guardei os códigos", exact: true })
    .click();
  await page.getByRole("button", { name: "Segurança", exact: true }).click();
  await page
    .getByRole("button", { name: "Desativar MFA", exact: true })
    .click();
  await page.getByLabel("Senha para desativar MFA").fill(password);
  await page.getByLabel("Código para desativar MFA").fill(
    await generate({
      secret: replacementSecret,
      epoch: Math.floor(Date.now() / 1000) + 30,
    }),
  );
  await page
    .getByRole("button", { name: "Confirmar desativação", exact: true })
    .click();
  await expect(
    page.getByRole("heading", { name: "Entrar", exact: true }),
  ).toBeVisible();
  await page.getByLabel("Usuário", { exact: true }).fill("admin");
  await page.getByLabel("Senha", { exact: true }).fill(password);
  await page.getByRole("button", { name: "Entrar", exact: true }).click();
  await expect(
    page.getByRole("button", { name: "Segurança", exact: true }),
  ).toBeVisible();
  expect(
    (await (await page.request.get("/api/session")).json()).user.mfaEnabled,
  ).toBe(false);
  expect(errors).toEqual([]);
});
