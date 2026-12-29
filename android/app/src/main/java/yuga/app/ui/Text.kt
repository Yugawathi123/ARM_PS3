package yuga.app.ui

import androidx.compose.material3.LocalTextStyle
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.TextUnit

/** The app's translated text. Screens that do not import material3.Text get this one. */
@Composable
fun Text(
    text: String, modifier: Modifier = Modifier, color: Color = Color.Unspecified, fontSize: TextUnit = TextUnit.Unspecified,
    fontWeight: FontWeight? = null, style: TextStyle = LocalTextStyle.current, maxLines: Int = Int.MAX_VALUE,
    overflow: TextOverflow = TextOverflow.Clip, lineHeight: TextUnit = TextUnit.Unspecified, textAlign: TextAlign? = null,
) = androidx.compose.material3.Text(Tr.of(LocalContext.current, text), modifier = modifier, color = color, fontSize = fontSize,
    fontWeight = fontWeight, style = style, maxLines = maxLines, overflow = overflow, lineHeight = lineHeight,
    textAlign = textAlign)

@Composable
fun englishUi() = Tr.english(LocalContext.current)

@Composable
fun headlineText(stored: String, fixed: String) = Tr.headline(LocalContext.current, stored, fixed)

@Composable
fun tr(english: String) = Tr.of(LocalContext.current, english)

@Composable
fun trf(template: String, vararg values: Any) = Tr.f(LocalContext.current, template, *values)
