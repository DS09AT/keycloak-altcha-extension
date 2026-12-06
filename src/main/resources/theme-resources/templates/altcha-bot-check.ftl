<#-- SPDX-License-Identifier: Apache-2.0 -->
<#--
  Optional placement for the ALTCHA bot check. Without it, the script puts its status line above the
  submit button. Renders nothing unless the current flow step issued a challenge.
  Usage inside a protected form: <#import "altcha-bot-check.ftl" as altcha> ... <@altcha.slot/>
-->
<#macro slot>
  <#if altchaBotCheck??>
    <div data-altcha-slot></div>
    <noscript><p class="${properties.kcInputErrorMessageClass!}">${msg("altchaNoScript")}</p></noscript>
  </#if>
</#macro>
