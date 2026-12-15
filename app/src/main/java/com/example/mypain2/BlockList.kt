package com.example.mypain2

import android.content.Context
import android.util.Log
import java.io.File

class BlockList(private val context: Context) {
    private val listRules: MutableList<String> = mutableListOf()
    private var setRules: Set<String> = emptySet()
    private fun addRule(lineRule: String) {
        var rule = lineRule.trim().lowercase()
        if (rule.isEmpty() || rule.startsWith("!") || rule.startsWith("#")) return
        // Очищаем синтаксис Adblock-правил
        rule = rule.removePrefix("||")
            .substringBefore('^')
            .trim('.')

        if (rule.isNotEmpty()) {
            listRules.add(rule) // Добавляем именно очищенное правило
        }
    }

    fun readFileRules() {
        try {
            context.assets.open("filter.txt").bufferedReader().use() {
                    reader -> reader.forEachLine { line ->
                addRule(line)
            }
            }
            setRules = listRules.toSet()
            listRules.clear()
            Log.d("MyVpnService", "Загружены домены из файла")
        } catch (e: Exception) {
            Log.e(" BlockList", "Ошибка при чтении файла правил", e)
        }

    }

    fun containsDomain(domainName: String): Boolean{
        if(setRules == emptySet<String>()){
            Log.d("BlockList", "ERROR empty Set")
            return false;
        }
        var tempDomainName = domainName
        while(tempDomainName.contains('.')){
            if(tempDomainName in setRules){
                return true
            }
            else{
                tempDomainName = tempDomainName.substringAfter(".")
            }
        }
        return false
    }

}